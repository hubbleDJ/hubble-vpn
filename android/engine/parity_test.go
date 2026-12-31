package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"hvpn/core"
	"hvpn/drivers/openvpn"
	"hvpn/internal/homenet"
)

func TestParityTransfer(t *testing.T) {
	rule := "away|192.168.10.1|192.168.10.0/24|" + strings.Repeat("a", 64)
	a := emptyArchive()
	a.Settings = object{"ipMode": "ipv4", "pingIntervalSeconds": 60, "probeConcurrency": 8, "switchThresholdMs": 450}
	a.Geo = []object{{"id": "code", "kind": "geosite", "code": "telegram"}}
	a.Profiles = []object{
		{"id": "ssh", "type": "ssh", "autoConnect": true, "networkRule": rule, "custom": object{"host": "server.example.org", "port": 22, "key": "SHA256:" + base64.RawStdEncoding.EncodeToString(random(32)), "user": "tester"},
			"accessChecks": []object{{"url": "https://example.org/"}}, "routing": object{"geo": object{"proxy": []string{"code"}}}},
		{"id": "direct1", "type": "bypass", "routing": object{"proxy": []string{"example.org"}}},
		{"id": "office", "type": "openvpn", "configs": []object{{"id": "ovpn"}}, "authMode": "otp"},
	}
	a.Keys["ssh"] = base64.StdEncoding.EncodeToString(random(32))
	a.Bundles["ovpn"] = object{"files": object{"profile.ovpn": []byte("client\nremote vpn.example.org\nca credential-0.bin\nauth-user-pass\n"), "credential-0.bin": random(52)}}
	input, err := fromArchive([]byte(compact(a)))
	if err != nil || len(input["profiles"].([]object)) != 3 || validateTransfer([]byte(compact(input))) != nil {
		t.Fatal("valid desktop profiles must be usable")
	}
	raw, err := toArchive([]byte(compact(input)))
	var again archive
	if err != nil || json.Unmarshal(raw, &again) != nil {
		t.Fatal("export failed")
	}
	if len(again.Profiles) != 3 || len(again.Keys) != 1 || len(again.Bundles) != 1 || len(again.Geo) != 1 || text(again.Geo[0], "code") != "telegram" || text(again.Settings, "ipMode") != "ipv4" {
		t.Fatal("missing dependencies")
	}
	filters, err := importedFilters(again.Profiles[0])
	if err != nil || len(filters) != 1 || filters[0] != homenet.Legacy(rule)[0] || !flag(again.Profiles[0], "autoConnect") || len(list(again.Profiles[0], "accessChecks")) != 1 || text(again.Profiles[2], "authMode") != "otp" {
		t.Fatal("profile settings lost")
	}
}

func TestFilterImportValidation(t *testing.T) {
	valid := object{"name": "Lab", "ssid": "Guest", "mac": "02:12:34:56:78:90"}
	deny := object{"name": "Other", "certificate": strings.Repeat("a", 64), "exclude": true}
	rules, err := importedFilters(object{"networkFilters": []object{valid, deny}})
	if err != nil || len(rules) != 2 || rules[0].SSID != "Guest" || !rules[1].Exclude {
		t.Fatal("filters lost")
	}
	for _, bad := range []object{
		{"networkFilters": []object{valid, valid}},
		{"networkFilters": []object{{"name": "Unknown", "ssid": "Guest", "unknown": true}}},
		{"networkFilters": []object{{"name": "Empty"}}},
		{"networkFilters": "invalid"},
		{"networkRule": "away|broken"},
	} {
		if _, err := importedFilters(bad); err == nil {
			t.Fatal("invalid import accepted")
		}
	}
}

func TestVPNImportBoundaries(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, _ := w.Create("vpn/lab.ovpn")
	f.Write([]byte("client\nremote test.invalid\nauth-user-pass\nca file.crt\nroute 10.1.0.0 255.255.0.0\n"))
	f, _ = w.Create("vpn/file.crt")
	secret := random(40)
	f.Write(secret)
	w.Close()
	nodes, err := readVPNFile(buf.Bytes())
	if err != nil || !nodes[0].NeedsAuth || len(nodes[0].Routes) != 1 || !bytes.Equal(nodes[0].vpn.Files["credential-0.bin"], secret) {
		t.Fatal("zip import")
	}
	data, _ := json.Marshal(nodes)
	if bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(secret))) {
		t.Fatal("credential in metadata")
	}
	for _, bad := range []string{"up script", "ca /tmp/file", "management 127.0.0.1 5555", "config file", "plugin something"} {
		if _, err = readVPNFile([]byte("client\nremote example.org\n" + bad)); err == nil {
			t.Fatal("unsupported directive")
		}
	}
	if _, err = parse(compact(object{"kind": "bypass"})); err == nil {
		t.Fatal("subscription became a direct profile")
	}
}

func TestChecksNoRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("redirect followed") }))
	defer target.Close()
	origin := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	defer origin.Close()
	if available(t.Context(), []string{origin.URL}, &net.Dialer{}) {
		t.Fatal("unverified redirect accepted for a required site")
	}
	for _, bad := range []string{"file:///invalid", "http://example.org/?test", "https://name@example.org", "https://example.org/#"} {
		if validChecks([]string{bad}) {
			t.Fatal("bad site")
		}
	}
	if available(t.Context(), []string{origin.URL}, profileDialer{mustCore(t), "missing", 7}) {
		t.Fatal("direct fallback")
	}
}
func mustCore(t *testing.T) *core.Core {
	c, err := core.New(core.Config{}, nil, &net.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestManagementPacketBridge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m")
	if len(path) > 100 {
		path = filepath.Join(os.TempDir(), "hvpn-"+fresh("m"))
	}
	server, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	a, err := net.DialUnix("unix", nil, server.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := server.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	l := new(vpnLink)
	defer l.Close()
	info := openvpn.Interface{Local: netip.MustParseAddr("10.1.0.2")}
	if err = l.request(a, "OPENTUN", "tun", &info); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 128)
	oob := make([]byte, unix.CmsgSpace(4))
	n, nc, _, _, err := b.ReadMsgUnix(payload, oob)
	if err != nil || string(payload[:n]) != "needok 'OPENTUN' ok\n" {
		t.Fatal("management response")
	}
	control, err := unix.ParseSocketControlMessage(oob[:nc])
	if err != nil || len(control) != 1 {
		t.Fatal("missing rights")
	}
	fd, err := unix.ParseUnixRights(&control[0])
	if err != nil || len(fd) != 1 {
		t.Fatal("missing descriptor")
	}
	peer := os.NewFile(uintptr(fd[0]), "test")
	defer peer.Close()
	peer.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err = l.bind(info); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := l.DialContext(ctx, "udp", "10.1.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = conn.Write([]byte("test")); err != nil {
		t.Fatal(err)
	}
	n, err = peer.Read(payload)
	if err != nil || n != 32 || payload[9] != 17 || string(payload[28:32]) != "test" {
		t.Fatal("outbound UDP")
	}
	// Swapping both endpoints leaves IP and UDP checksums unchanged.
	for _, i := range []int{0, 1, 2, 3} {
		payload[12+i], payload[16+i] = payload[16+i], payload[12+i]
	}
	for _, i := range []int{0, 1} {
		payload[20+i], payload[22+i] = payload[22+i], payload[20+i]
	}
	if _, err = peer.Write(payload[:n]); err != nil {
		t.Fatal(err)
	}
	n, err = conn.Read(payload)
	if err != nil || string(payload[:n]) != "test" {
		t.Fatal("inbound UDP")
	}
}

type parityDriver map[string]time.Duration

func (d parityDriver) Probe(_ context.Context, t core.Target) (time.Duration, error) {
	return d[t.Node.ID], nil
}
func (d parityDriver) Open(_ context.Context, t core.Target) (core.Session, error) {
	return paritySession(d[t.Node.ID]), nil
}

type paritySession time.Duration

func (s paritySession) OpeningLatency() time.Duration { return time.Duration(s) }
func (paritySession) Done() <-chan struct{}           { return nil }
func (paritySession) Close() error                    { return nil }
func (paritySession) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, core.ErrNetwork
}

func TestSlowSessionReviewAndStaleFailure(t *testing.T) {
	p := core.Profile{ID: "test", Rules: []core.Rule{{Action: core.Via, Match: core.All}}, Nodes: []core.Node{
		{ID: "slow", Protocol: "proxy", Priority: 10},
		{ID: "disabled", Protocol: "proxy", Disabled: true},
		{ID: "reserve", Protocol: "proxy", Archive: true},
	}}
	driver := parityDriver{"slow": 650 * time.Millisecond, "reserve": 115 * time.Millisecond, "disabled": 10 * time.Millisecond}
	c, err := core.New(core.Config{Profiles: []core.Profile{p}, MaxLatency: 800 * time.Millisecond, BlockOnFailure: true}, map[string]core.Driver{"proxy": driver}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	if err = c.Connect(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	st, _ := c.Status(p.ID)
	cfg := settings{SwitchThresholdMs: 800, ProbeConcurrency: 4, SwitchCooldownSeconds: 120}
	if st.NodeID != "slow" || review(ctx, c, p, st, cfg, nil, 650*time.Millisecond, false) {
		t.Fatal("must keep a healthy primary")
	}
	if !review(ctx, c, p, st, cfg, nil, 1257*time.Millisecond, false) {
		t.Fatal("expected a switch despite cooldown")
	}
	c.FailSession(p.ID, st.SessionID)
	next, _ := c.Status(p.ID)
	if next.NodeID != "reserve" || next.SessionID == st.SessionID {
		t.Fatal("old failure retired replacement")
	}
	c.FailSession(p.ID, next.SessionID)
	route, err := c.Route("example.org")
	if err != nil || route.Action != core.Block {
		t.Fatal("a failed profile must block instead of falling through")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if (&monitor{}).retrySubscription(cancelled, c, p.ID, nil) == nil {
		t.Fatal("cancelled retry succeeded")
	}
	if err := (&monitor{}).retrySubscription(ctx, c, p.ID, nil); err != nil {
		t.Fatal(err)
	}
	restored, _ := c.Status(p.ID)
	if restored.SessionID == 0 || restored.State != core.Connected {
		t.Fatal("lost subscription did not recover")
	}
	c.FailSession(p.ID, restored.SessionID)
	if err := c.Disconnect(p.ID); err != nil {
		t.Fatal(err)
	}
	if (&monitor{}).retrySubscription(ctx, c, p.ID, nil) == nil {
		t.Fatal("late retry undid explicit disconnect")
	}
	if idle, _ := c.Status(p.ID); idle.State != core.Idle {
		t.Fatal("manual disconnect should stay idle")
	}
}

func TestOwnedAndLinkedRules(t *testing.T) {
	a := emptyArchive()
	a.Routes = []object{{"id": "route-shared", "name": "shared", "routing": object{"proxy": []string{"domain:shared.invalid"}}}}
	a.Profiles = []object{
		{"id": "p", "type": "subscription", "routingProfileId": "route-shared", "customRouting": object{"proxy": []string{"domain:private.invalid"}}},
		{"id": "general", "type": "direct", "routing": object{"block": []string{"domain:blocked.invalid"}}, "accessChecks": []object{{"url": "https://example.org/"}}},
	}
	input, err := fromArchive([]byte(compact(a)))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := toArchive([]byte(compact(input)))
	var next archive
	if err != nil || json.Unmarshal(raw, &next) != nil || len(next.Profiles) != 2 {
		t.Fatal("missing profiles")
	}
	p := next.Profiles[0]
	own := list(obj(p, "customRouting"), "proxy")
	if len(own) != 1 || own[0] != "domain:private.invalid" || text(p, "routingProfileId") == "" {
		t.Fatal("missing owned rules")
	}
	if len(list(next.Profiles[1], "accessChecks")) != 1 || len(list(obj(next.Profiles[1], "routing"), "block")) != 1 {
		t.Fatal("general checks lost")
	}
}

func TestActivateArchivedVPN(t *testing.T) {
	a := emptyArchive()
	a.Profiles = []object{{"id": "office", "type": "openvpn", "configs": []object{{"id": "test"}}, "hvpnStoredOnly": true, "autoConnect": true}}
	a.Bundles["test"] = object{"files": object{"profile.ovpn": []byte("client\nremote test.invalid\nauth-user-pass\n")}}
	req := bytes.NewBufferString(compact(object{"op": "activate"}) + "\n" + compact(a))
	var output bytes.Buffer
	if transfer(req, &output) != 0 {
		t.Fatal("unable to activate")
	}
	var doc object
	if json.Unmarshal(output.Bytes(), &doc) != nil || len(list(doc, "profiles")) != 1 {
		t.Fatal("missing activated profile")
	}
	p := list(doc, "profiles")[0].(object)
	if flag(p, "autoConnect") || len(list(p, "sources")) != 1 {
		t.Fatal("incorrect restored settings")
	}
}

func TestPortableGeoCatalog(t *testing.T) {
	t.Chdir(t.TempDir())
	field := func(key byte, data []byte) []byte { return append([]byte{8*key + 2, byte(len(data))}, data...) }
	a := emptyArchive()
	a.Geo = []object{{"id": "office", "name": "Офис", "kind": "geoip", "code": "RU"}}
	a.Databases = map[string][]byte{
		"geoip.dat":   field(1, append(field(1, []byte("RU")), field(2, append(field(1, []byte{192, 0, 2, 0}), 16, 24))...)),
		"geosite.dat": field(1, append(field(1, []byte("CATEGORY-RU")), field(2, append([]byte{8, 2}, field(2, []byte("example.org"))...))...)),
	}
	doc, err := readArchive([]byte(compact(a)), true)
	if err != nil || text(obj(doc, "geoNames"), "geoip:ru") != "Офис" || !flag(doc, "databases") {
		t.Fatal("standalone geodata", err)
	}
	if stageDatabases(a.Databases) == nil {
		t.Fatal("overwrote existing data")
	}
	raw, err := toArchive([]byte(compact(doc)))
	var result archive
	if err != nil || json.Unmarshal(raw, &result) != nil || len(result.Geo) != 1 || text(result.Geo[0], "name") != "Офис" {
		t.Fatal("lost catalog", err)
	}
	for k, v := range a.Databases {
		if !bytes.Equal(v, result.Databases[k]) {
			t.Fatal("lost database")
		}
	}
	delete(doc, "databases")
	raw, err = toArchive([]byte(compact(doc)))
	if err != nil || bytes.Contains(raw, []byte("databases")) {
		t.Fatal("ignored selection")
	}
	t.Chdir(t.TempDir())
	a.Databases["geoip.dat"] = []byte("invalid")
	if stageDatabases(a.Databases) == nil {
		t.Fatal("corrupt data")
	}
	a.Databases["../unexpected"] = a.Databases["geosite.dat"]
	if stageDatabases(a.Databases) == nil {
		t.Fatal("unknown filename")
	}
	if files, _ := os.ReadDir("."); len(files) != 0 {
		t.Fatal("wrote files despite invalid metadata")
	}
}

func TestFirstReviewPrefersFasterEqualPriority(t *testing.T) {
	p := core.Profile{ID: "test", Nodes: []core.Node{{ID: "slow", Protocol: "proxy"}, {ID: "fast", Protocol: "proxy"}}}
	driver := parityDriver{"slow": 540 * time.Millisecond, "fast": 115 * time.Millisecond}
	c, err := core.New(core.Config{Profiles: []core.Profile{p}, MaxLatency: 800 * time.Millisecond}, map[string]core.Driver{"proxy": driver}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := t.Context()
	if err := c.Select(ctx, p.ID, core.Selection{FirstReady: true, SavedNode: "slow", Candidates: verifySites(nil)}); err != nil {
		t.Fatal(err)
	}
	st, _ := c.Status(p.ID)
	cfg := settings{SwitchThresholdMs: 800, ProbeConcurrency: 4, SwitchCooldownSeconds: 120}
	if st.NodeID != "slow" || !st.FirstReady || review(ctx, c, p, st, cfg, nil, st.Latency, false) {
		t.Fatal(st)
	}
	if !reviewCandidates(ctx, c, p, st, cfg, nil, st.Latency, false, true) {
		t.Fatal("missed fast peer during cooldown")
	}
	if live, _ := c.Status(p.ID); live.NodeID != "fast" || live.FirstReady {
		t.Fatal(live)
	}
}
