package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	xcore "github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	"hvpn/core"
)

func TestImport(t *testing.T) {
	user := rand.Text()
	link := "vless://" + user + "@example.org:443?type=grpc&security=reality&pbk=" + rand.Text() + "&sni=example.org&serviceName=lab#Lab"
	nodes, err := parse(base64.StdEncoding.EncodeToString([]byte(link + "\n" + link)))
	if err != nil || len(nodes) != 1 || nodes[0].Name != "Lab" {
		t.Fatal("import")
	}
	raw, _ := json.Marshal(nodes)
	if bytes.Contains(raw, []byte(user)) || bytes.Contains(raw, []byte("pbk")) {
		t.Fatal("credentials in description")
	}
	for _, bad := range []string{"", "[Interface]\n", "http://example.org", strings.Replace(link, "grpc", "bogus", 1), strings.Replace(link, "grpc", "grpc&allowInsecure=true", 1)} {
		if _, err := parse(bad); err == nil {
			t.Error("invalid source accepted")
		}
	}
}

func localVLESS(t *testing.T) (string, *xcore.Instance) {
	t.Helper()
	// Both ends live on loopback. No test credential or CA is part of the APK.
	b := random(16)
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	id := fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	local, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	port := local.Addr().(*net.TCPAddr).Port
	local.Close()
	body, _ := json.Marshal(object{"log": object{"loglevel": "none"}, "inbounds": []object{{
		"listen": "127.0.0.1", "port": port, "protocol": "vless", "settings": object{"clients": []object{{"id": id}}, "decryption": "none"},
	}}, "outbounds": []object{{"protocol": "freedom", "settings": object{}}}})
	server, e := xcore.StartInstance("json", body)
	if e != nil {
		t.Fatal("listener startup")
	}
	return fmt.Sprintf("vless://%s@127.0.0.1:%d?encryption=none&type=tcp#Lab", id, port), server
}

func TestRealXraySession(t *testing.T) {
	source, server := localVLESS(t)
	defer server.Close()
	https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "confirmed") }))
	defer https.Close()
	pool := x509.NewCertPool()
	pool.AddCert(https.Certificate())
	nodes, e := parse(source)
	if e != nil {
		t.Fatal(e)
	}
	d := driver{nodes: map[string]descriptor{nodes[0].ID: nodes[0]}, check: https.Listener.Addr().String(), tlsConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}}
	// Exercise the real transport without a profile or active capture.
	kernel, err := core.New(core.Config{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer kernel.Close()
	empty := driver{nodes: map[string]descriptor{}, check: d.check, tlsConfig: d.tlsConfig}
	lab := engine{core: kernel, transport: &empty}
	probe := request{Op: "ping-source", Raw: source, Nodes: []string{nodes[0].ID, nodes[0].ID}}
	var result response
	if err := lab.execute(probe, &result); err != nil || len(result.Ping) != 1 || result.Ping[nodes[0].ID] < 0 || len(empty.nodes) != 0 || lab.capture != nil {
		t.Fatalf("standalone source probe failed: %v", err)
	}
	probe.Nodes = []string{"not-in-source"}
	if err := lab.execute(probe, &response{}); err != core.ErrUnknown {
		t.Fatal("unknown source node accepted")
	}
	nc := core.Node{Protocol: "VLESS", ID: nodes[0].ID}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	s, e := d.Open(ctx, core.Target{Node: nc})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	transport := &http.Transport{DialContext: s.DialContext, TLSClientConfig: d.tlsConfig, DisableKeepAlives: true}
	resp, e := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get(https.URL)
	if e != nil {
		t.Fatal("tunnel request failed")
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if string(got) != "confirmed" {
		t.Fatal("bad tunnel response")
	}
}

// Shut down one real VLESS endpoint and prove the monitor changes the
// profile's egress and can still complete TLS over the surviving endpoint.
func TestRealXrayFailover(t *testing.T) {
	first, primary := localVLESS(t)
	second, backup := localVLESS(t)
	defer backup.Close()
	defer func() {
		if primary != nil {
			primary.Close()
		}
	}()
	check := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer check.Close()
	pool := x509.NewCertPool()
	pool.AddCert(check.Certificate())
	nodes, err := parse(first + "\n" + second)
	if err != nil || len(nodes) != 2 {
		t.Fatal("expected two local endpoints")
	}
	d := &driver{nodes: map[string]descriptor{}, check: check.Listener.Addr().String(), tlsConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}}
	p := core.Profile{ID: "test", Rules: []core.Rule{{Action: core.Via, Match: core.All}}}
	for _, n := range nodes {
		d.nodes[n.ID] = n
		p.Nodes = append(p.Nodes, core.Node{ID: n.ID, Protocol: "VLESS", SharedProbe: true})
	}
	k, err := core.New(core.Config{Profiles: []core.Profile{p}, BlockOnFailure: true, ProbeTimeout: 3 * time.Second}, map[string]core.Driver{"VLESS": d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := k.Restore(ctx, p.ID, nodes[0].ID); err != nil {
		t.Fatal(err)
	}
	st, _ := k.Status(p.ID)
	if st.NodeID != nodes[0].ID {
		t.Fatal("did not start on primary")
	}
	primary.Close()
	primary = nil
	m := &monitor{samples: map[string]sample{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.watch(ctx, k, d, p, settings{DisableIPCheck: true, PingIntervalSeconds: 2}, nil)
	}()
	defer func() { cancel(); <-done }()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("no automatic replacement after primary shutdown")
		case <-time.After(50 * time.Millisecond):
			after, _ := k.Status(p.ID)
			if after.NodeID != nodes[1].ID {
				continue
			}
			route, err := k.Route("test.invalid")
			if err != nil || route.Action != core.Via || route.SessionID != after.SessionID {
				t.Fatal("replacement route was not published")
			}
			if _, err := d.verify(ctx, profileDialer{k, p.ID, after.SessionID}); err != nil {
				t.Fatal("TLS over replacement failed")
			}
			return
		}
	}
}

func random(n int) []byte { b := make([]byte, n); rand.Read(b); return b }

func TestTUNFormats(t *testing.T) {
	for _, version := range []byte{4, 6} {
		reader, writer, _ := os.Pipe()
		raw := []byte{version << 4, 1, 2, 3}
		writer.Write(raw)
		packet := make([]byte, 128)
		n, e := (tun{reader}).Read(packet)
		if e != nil || n != 8 || packet[3] != map[byte]byte{4: 2, 6: 30}[version] {
			t.Fatal("header")
		}
		if n, e = (tun{writer}).Write(packet[:n]); n != 8 || e != nil {
			t.Fatal("write")
		}
		buf := make([]byte, 4)
		reader.Read(buf)
		if !bytes.Equal(buf, raw) {
			t.Fatal("outgoing TUN prefix")
		}
		reader.Close()
		writer.Close()
	}
}

func TestFailedProfileNeverFallsThrough(t *testing.T) {
	for _, block := range []bool{true, false} {
		c, e := core.New(core.Config{BlockOnFailure: block, Profiles: []core.Profile{{ID: "test", Rules: []core.Rule{{Action: core.Via, Match: core.All}}}}}, nil, &net.Dialer{})
		if e != nil {
			t.Fatal(e)
		}
		if c.Connect(t.Context(), "test") == nil {
			t.Fatal("should fail")
		}
		route, e := c.Route("example.org")
		if e != nil || (route.Action == core.Block) != block {
			t.Fatal(route)
		}
		c.Disconnect("test")
		route, _ = c.Route("example.org")
		if route.Action != core.Direct {
			t.Fatal(route)
		}
		c.Close()
	}
}

func TestPeerLimitsAndDefaultRoute(t *testing.T) {
	encode := base64.StdEncoding.EncodeToString
	secret := encode(random(32))
	psk := encode(random(32))
	wire := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.8.0.3/32\nDNS = 10.8.0.1\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = example.org:1234\nAllowedIPs = 10.8.0.0/16,192.0.2.0/24", secret, encode(random(32)), psk)
	wire = strings.Replace(wire, "[Peer]", "MTU = 1350\n[Peer]\nPersistentKeepalive = 0", 1)
	nodes, err := parse(wire)
	if err != nil || len(nodes) != 1 {
		t.Fatal("peer import")
	}
	h := nodes[0].home
	if h.MTU != 1350 || h.Keepalive == nil || *h.Keepalive != 0 || len(h.AllowedIPs) != 2 || fullTunnel(h) || encode(h.PresharedKey) != psk {
		t.Fatal("lost peer constraints")
	}
	data, _ := json.Marshal(nodes)
	if bytes.Contains(data, []byte(secret)) || bytes.Contains(data, []byte(psk)) {
		t.Fatal("key exposed")
	}
	if _, err = parse(wire + "\n[Peer]\n"); err == nil {
		t.Fatal("multiple peers")
	}
	if _, err = parse(wire + "\nPostUp = invalid"); err == nil {
		t.Fatal("script")
	}
	if _, err = parse(wire + ",invalid"); err == nil {
		t.Fatal("prefix")
	}
	raw, _ := json.Marshal(object{"Profiles": []object{{"ID": "lab", "Sources": []object{{"Raw": wire, "Enabled": true, "Servers": []object{{"ID": nodes[0].ID, "Enabled": true}}}}}}})
	var spec config
	if json.Unmarshal(raw, &spec) != nil {
		t.Fatal("spec")
	}
	up := &uplink{}
	c, err := core.New(core.Config{}, nil, up)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	e := engine{core: c, up: up}
	if err = e.apply(spec); err != nil {
		t.Fatal(err)
	}
	if r := e.config.Profiles[0].Rules; len(r) != 2 || r[0].Action != core.Via || r[1].Value != "192.0.2.0/24" {
		t.Fatal("allowed routes")
	}
}

func TestRealSubscriptionParsing(t *testing.T) {
	user := rand.Text()
	text := "trojan://" + user + "@example.org:443?type=ws&path=%2Fservice#Test server\r\n\nvless://" + user + "@example.net:443?security=tls#Lab"
	servers, e := parse(base64.RawStdEncoding.EncodeToString([]byte(text)))
	if e != nil || len(servers) != 2 || servers[0].Name != "Test server" || servers[1].Protocol != "VLESS" {
		t.Fatal("multiline subscription")
	}
}

func TestInstalledGeoSets(t *testing.T) {
	base := os.Getenv("HVPN_TEST_GEODIR")
	if base == "" {
		t.Skip("no local GeoIP/GeoSite fixtures")
	}
	for kind, value := range map[string]string{"geoip": "ru", "geosite": "category-ru"} {
		set, err := loadSet(base+"/"+kind+".dat", kind, value)
		if err != nil || set == nil {
			t.Fatal(kind, err)
		}
		if set.Contains("example.invalid", netip.MustParseAddr("192.0.2.1")) {
			t.Fatal("unexpected match")
		}
	}
}
