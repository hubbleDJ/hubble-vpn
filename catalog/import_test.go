package catalog

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hvpn/core"
)

func write(t *testing.T, dir, path string, data []byte) {
	t.Helper()
	full := filepath.Join(dir, path)
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func encoded(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestReadExisting(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	root := filepath.Join(home, ".hvpn")
	dir := "bundle-" + strings.Repeat("a", 24)
	write(t, root, dir+"/profile.ovpn", []byte("client\nremote \"example.test\" \"1194\"\nca \"credential-0.bin\"\nauth-user-pass\nroute 10.1.0.0 255.255.0.0\n"))
	write(t, root, dir+"/credential-0.bin", []byte(rand.Text()))
	type obj = map[string]any
	private := rand.Text()
	node := func(id string) obj {
		return obj{"id": id, "outbound": obj{"tag": id, "protocol": "vless", "settings": obj{"vnext": []any{obj{
			"address": "node.invalid", "port": 443, "users": []any{obj{"id": private, "encryption": "none"}}}}},
			"streamSettings": obj{"network": "ws", "security": "tls"}}}
	}
	store := obj{
		"state": obj{"version": 2, "settings": obj{"switchThresholdMs": 208, "ipMode": "ipv4", "probeConcurrency": 4}, "profiles": []any{
			obj{"id": "work", "type": "openvpn", "username": private, "authMode": "otp", "autoConnect": true,
				"configs": []any{obj{"id": "cfg"}}, "routing": obj{"proxy": []string{"10.2.1.1", "domain:internal.test"}}},
			obj{"id": "other", "type": "subscription", "configs": []any{
				obj{"id": "one", "servers": []any{obj{"id": "s", "priority": -7}, obj{"id": "disabled", "enabled": false}, obj{"id": "excluded", "filtered": true}}},
				obj{"id": "two", "servers": []any{obj{"id": "s", "priority": -1}, obj{"id": "disabled", "priority": 3}}},
				obj{"id": "off", "enabled": false, "servers": []any{obj{"id": "skip"}}}},
				"archive": []any{obj{"id": "excluded"}, obj{"id": "hidden", "filtered": true}, obj{"id": "skip"}, obj{"id": "backup"}, obj{"id": "unknown"}},
				"routing": obj{"proxy": []string{"domain_suffix:service.test/"}, "ignore": []string{"*.other.test"}}},
			obj{"id": "general", "type": "direct", "routing": obj{"block": []string{"denied.test"}}},
		}},
		"sources": obj{"one": private}, "sourceAliases": obj{"two": "one"},
		"nodes": obj{"excluded": node("excluded"), "hidden": node("hidden"), "s": node("s"), "disabled": node("disabled"), "skip": node("skip"), "backup": node("backup"),
			"unknown": obj{"id": "unknown", "unsupported": true}},
		"imports": obj{"cfg": obj{"folder": dir, "selected_file": "profile.ovpn"}},
	}
	original := encoded(t, store)
	write(t, root, "store.json", original)
	write(t, root, "last_connections.json", encoded(t, obj{"version": 1, "profiles": obj{"work": obj{"configId": "cfg"}, "other": obj{"serverId": "s"}}}))
	c, err := Existing()
	if err != nil {
		t.Fatal(err)
	}
	if c.data.Sources["two"] != private {
		t.Fatal("missing source binding")
	}
	if got := c.Summary(); got.Profiles != 2 || got.OpenVPN != 1 || got.Xray != 4 || got.Disabled != 2 || got.Skipped != 1 || got.Archive != 1 || got.Restorable != 2 {
		t.Fatal(got)
	}
	cfg, err := c.Config(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Profiles[0].ID != "work" || len(cfg.Profiles[0].Rules) != 2 || cfg.Profiles[0].Rules[0].Value != "10.2.1.1/32" ||
		!cfg.Profiles[0].AutoConnect || cfg.Profiles[1].Nodes[0].Priority != -1 || cfg.IPMode != "ipv4" ||
		cfg.MaxLatency != 208*time.Millisecond || cfg.ParallelProbes != 4 {
		t.Fatal("routing or selection changed")
	}
	if strings.Contains(string(encoded(t, cfg)), private) {
		t.Fatal("credential in public config")
	}
	instance, err := c.NewCore(Runtime{})
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if err := instance.Connect(t.Context(), "work"); !errors.Is(err, core.ErrAuth) {
		t.Fatal(err)
	}
	for _, host := range []string{"sub.denied.test", "2001:db8::1"} {
		if route, err := instance.Route(host); err != nil || route.Action != core.Block {
			t.Fatal(route, err)
		}
	}
	after, _ := os.ReadFile(filepath.Join(root, "store.json"))
	dirs, _ := os.ReadDir(home)
	entries, _ := os.ReadDir(root)
	if string(after) != string(original) || len(dirs) != 1 || len(entries) != 3 {
		t.Fatal("input modified")
	}
}

func TestStandaloneAndAdditionalProfiles(t *testing.T) {
	dir := t.TempDir()
	for _, id := range []string{"a", "b"} {
		write(t, dir, id+".ovpn", []byte("remote "+id+".test\nroute 192.0.2.1\n"))
	}
	one, err := Import(filepath.Join(dir, "a.ovpn"))
	if err != nil {
		t.Fatal(err)
	}
	two, err := one.WithProfile("home", filepath.Join(dir, "b.ovpn"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if one.Summary().Profiles != 1 || two.Summary().OpenVPN != 2 {
		t.Fatal("catalog mutation")
	}
	cfg, err := two.Config(nil)
	if err != nil || cfg.Profiles[0].Nodes[0].ID == cfg.Profiles[1].Nodes[0].ID {
		t.Fatal("node collision")
	}
	write(t, dir, "out.json", encoded(t, map[string]any{"outbounds": []any{
		map[string]any{"protocol": "trojan", "settings": map[string]any{"servers": []any{
			map[string]any{"address": "example.invalid", "port": 443, "password": rand.Text()}}}},
		map[string]any{"protocol": "freedom", "tag": "direct"},
	}}))
	more, err := two.WithProfile("personal", filepath.Join(dir, "out.json"), []core.Rule{{Action: core.Via, Match: core.All}})
	if err != nil || more.Summary().Xray != 1 {
		t.Fatal(err)
	}
}

func TestNoReferenceEscape(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "secret", []byte("fixture"))
	write(t, dir, "incoming/a.ovpn", []byte("client\nremote test.invalid\nca ref.crt\n"))
	if err := os.Symlink("../secret", filepath.Join(dir, "incoming/ref.crt")); err != nil {
		t.Fatal(err)
	}
	if _, err := Import(filepath.Join(dir, "incoming/a.ovpn")); err == nil {
		t.Fatal("accepted external reference")
	}
}

func fieldBytes(key byte, raw []byte) []byte {
	return append(binary.AppendUvarint([]byte{key<<3 | 2}, uint64(len(raw))), raw...)
}

func TestOnlyEffectiveRoutingIsApplied(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "store.json", []byte(`{"state":{"version":2,"profiles":[{
		"id":"general","type":"direct","routingProfileId":"route-one",
		"routing":{"block":["domain:shared.test"]},
		"customRouting":{"block":["domain:custom.test"]}
	}]}}`))
	c, err := Import(dir)
	if err != nil {
		t.Fatal(err)
	}
	k, err := c.NewCore(Runtime{})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	for host, want := range map[string]core.Action{"shared.test": core.Block, "custom.test": core.Direct} {
		if got, err := k.Route(host); err != nil || got.Action != want {
			t.Fatal(host, got, err)
		}
	}
}

func TestGeoSnapshot(t *testing.T) {
	dir := t.TempDir()
	entry := func(code string, data []byte) []byte {
		return fieldBytes(1, append(fieldBytes(1, []byte(code)), fieldBytes(2, data)...))
	}
	domains := entry("SITE", append([]byte{8, 2}, fieldBytes(2, []byte("deny.test"))...))
	ipnet := entry("NET", append(fieldBytes(1, []byte{192, 0, 2, 0}), 16, 24))
	version := strings.Repeat("a", 64)
	files := map[string]any{}
	for name, data := range map[string][]byte{"geosite.dat": domains, "geoip.dat": ipnet} {
		write(t, dir, "geodata/versions/"+version+"/"+name, data)
		sum := sha256.Sum256(data)
		files[name] = map[string]any{"sha256": hex.EncodeToString(sum[:])}
	}
	write(t, dir, "geodata/status.json", encoded(t, map[string]any{"version": version, "files": files}))
	write(t, dir, "store.json", []byte(`{"state":{"version":2,"profiles":[{"id":"general","type":"direct","routing":{"block":["geoip:net","geosite:site"]}}]}}`))
	c, err := Import(dir)
	if err != nil {
		t.Fatal(err)
	}
	k, err := c.NewCore(Runtime{})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	for name, want := range map[string]core.Action{"api.deny.test": core.Block, "notdeny.test": core.Direct, "192.0.2.15": core.Block, "192.0.3.15": core.Direct} {
		if r, err := k.Route(name); err != nil || r.Action != want {
			t.Fatal(name, r, err)
		}
	}
	write(t, dir, "geodata/versions/"+version+"/geoip.dat", []byte("broken"))
	if _, err := Import(dir); !errors.Is(err, ErrGeo) {
		t.Fatal("checksum ignored")
	}
	if g, err := parseSet([]byte{10, 255}, GeoRule{Kind: "geoip", Code: "net"}); err == nil || g != nil {
		t.Fatal("truncated set accepted")
	}
	g := geoSet{ip: true, reverse: true}
	if g.Contains("host.test", netip.Addr{}) {
		t.Fatal("reverse geoip matched hostname")
	}
}

type physicalProbe struct{ target string }

func (d *physicalProbe) DialContext(_ context.Context, netw, addr string) (net.Conn, error) {
	d.target = netw + " " + addr
	return nil, core.ErrDestination
}

func TestWireGuardLibraryBinding(t *testing.T) {
	dir := t.TempDir()
	key, psk, peer := make([]byte, 32), make([]byte, 32), make([]byte, 32)
	rand.Read(key)
	rand.Read(psk)
	rand.Read(peer)
	write(t, dir, "store.json", encoded(t, map[string]any{
		"customKeys": map[string][]byte{"wg": key},
		"library": map[string]any{
			"src-free": map[string]any{"kind": "wireguard", "key": key},
			"src-bound": map[string]any{"kind": "wireguard", "peer": map[string]any{
				"allowed": []string{"192.168.1.0/24"}, "psk": psk, "mtu": 1350, "keepalive": 0,
			}},
		},
		"state": map[string]any{"version": 2, "settings": map[string]any{"ipMode": "ipv4"},
			"profiles": []map[string]any{
				{"id": "wg", "type": "wireguard", "customSourceId": "src-bound",
					"custom": map[string]any{"host": "test.invalid", "ip": "10.77.0.2", "dns": "10.77.0.1",
						"port": 51820, "key": base64.StdEncoding.EncodeToString(peer)}},
				{"id": "general", "type": "direct"},
			},
		},
	}))
	c, err := Import(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := c.data.Custom["wg"]
	if len(p.AllowedIPs) != 1 || p.AllowedIPs[0].String() != "192.168.1.0/24" || string(p.PresharedKey) != string(psk) ||
		p.MTU != 1350 || p.Keepalive == nil || *p.Keepalive != 0 {
		t.Fatal("missing peer options")
	}
	if c.SourcePublicKey("src-free") == "" || c.SourcePublicKey("src-free") != c.ClientPublicKey("wg") ||
		c.SourcePublicKey("src-bound") != c.ClientPublicKey("wg") {
		t.Fatal("missing library public key")
	}
}

func TestCustomRoutes(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	rand.Read(key)
	write(t, dir, "store.json", encoded(t, map[string]any{
		"customKeys": map[string][]byte{"ssh": key},
		"state": json.RawMessage(`{"version":2,"settings":{"ipMode":"ipv4"},"profiles":[
   {"id":"lan","type":"bypass","routing":{"proxy":["server.test","10.1.2.0/24"],"ignore":["ignore.server.test"],"block":["blocked.server.test"]}},
   {"id":"ssh","type":"ssh","custom":{"host":"server.test","port":22,"user":"user","key":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","all":true}},
   {"id":"general","type":"direct"}
  ]}`),
	}))
	c, err := Import(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.ClientPublicKey("ssh"), "ssh-ed25519 ") {
		t.Fatal("missing public key")
	}
	dial := new(physicalProbe)
	k, err := c.NewCore(Runtime{Direct: dial})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if err = k.Connect(t.Context(), "lan"); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]core.Action{"server.test": core.Via, "10.1.2.7": core.Via, "ignore.server.test": core.Direct, "blocked.server.test": core.Block} {
		if route, err := k.Route(host); err != nil || route.Action != want {
			t.Fatal(host, route, err)
		}
	}
	k.DialContext(t.Context(), "tcp", "server.test:22")
	if dial.target != "tcp4 server.test:22" {
		t.Fatal("incorrect direct destination")
	}
	dial.target = ""
	if err = k.Connect(t.Context(), "ssh"); err == nil || dial.target != "tcp server.test:22" {
		t.Fatal("SSH did not use physical dialer")
	}
	if err = k.Disconnect("lan"); err != nil {
		t.Fatal(err)
	}
	if route, _ := k.Route("server.test"); route.ProfileID != "ssh" || route.Action != core.Block {
		t.Fatal("failed SSH fell back to direct", route)
	}
	if err = k.Disconnect("ssh"); err != nil {
		t.Fatal(err)
	}
	if route, _ := k.Route("server.test"); route.ProfileID != core.General {
		t.Fatal("stale bypass")
	}
}
