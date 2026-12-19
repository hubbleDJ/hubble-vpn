package desktop

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"hvpn/catalog"
	"hvpn/core"
	"hvpn/drivers/openvpn"
)

// Use the real store, command queue and routing core. Replace only the
// system capture and physical network so this can run alongside a live VPN.
func TestGeneralOnlyPanel(t *testing.T) {
	program, err := filepath.Abs("../../macos/Management")
	if err != nil {
		t.Fatal(err)
	}
	a := &controller{service: true,
		runtime: catalog.Runtime{Direct: echoDialer{}},
		startCapture: func(*core.Core, string) (*capture, error) {
			done := make(chan struct{})
			return &capture{name: "test", done: done, stop: func() { close(done) }}, nil
		}}
	defer a.close()
	b := newBoard(t.Context(), a, t.TempDir(), program)
	call, run := panelClient(t, a, "")
	current := call("state", nil)
	state := current["state"].(object)
	profiles := state["profiles"].([]any)
	if len(profiles) != 1 || profiles[0].(object)["id"] != core.General || b.activated() {
		t.Fatal("expected a fresh catalogue containing only General")
	}
	profiles[0].(object)["routing"].(object)["block"] = []string{"blocked.invalid"}
	saved := call("state", object{"state": state, "revision": current["revision"]})
	if saved["revision"] == current["revision"] || saved["readiness"].(object)["problem"] != "" {
		t.Fatal("state edit did not reach the core")
	}
	assertRouting := func(action, status string, active bool) {
		t.Helper()
		rt := run(object{"action": action, "profileId": core.General})
		ps := rt["profiles"].(object)
		if rt["enforcementActive"] != active || len(ps) != 1 || ps[core.General].(object)["status"] != status {
			t.Fatal("unexpected state after", action)
		}
	}
	assertRouting("start-routing", "direct", true)
	if !b.activated() || call("route", object{"host": "sub.blocked.invalid"})["route"] != "Заблокировано" {
		t.Fatal("General block rule not applied")
	}
	for _, network := range []string{"tcp", "udp"} {
		if _, e := a.kernel.DialContext(t.Context(), network, "sub.blocked.invalid:443"); !errors.Is(e, core.ErrBlocked) {
			t.Fatal("blocked flow was allowed", network)
		}
		conn, e := a.kernel.DialContext(t.Context(), network, "echo.invalid:443")
		if e != nil {
			t.Fatal(e)
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		_, writeErr := io.WriteString(conn, "ok")
		var buf [2]byte
		_, readErr := io.ReadFull(conn, buf[:])
		_ = conn.Close()
		if writeErr != nil || readErr != nil || string(buf[:]) != "ok" {
			t.Fatal("direct round trip failed", network)
		}
	}
	assertRouting("stop-routing", "off", false)
}

// Run the packaged adapter's source through the same user-only protocol
// with an empty HOME. No actual daemon, system network or catalogue access.
func TestPanelImportsAndPushedRules(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("requires command line tools")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	home := t.TempDir()
	a := &controller{service: true, runtime: catalog.Runtime{Direct: testSession{}, Credentials: auth, OpenVPNTransport: func(d openvpn.Driver) core.Driver { return testDriver{d} }}}
	defer a.close()
	program, err := filepath.Abs("../../macos/Management")
	if err != nil {
		t.Fatal(err)
	}
	b := newBoard(ctx, a, home, program)
	if msg := b.initialize(); msg != "" || b.problem != "" || b.activated() {
		t.Fatal("seed", msg, b.problem)
	}
	change := func(op string, input object) {
		t.Helper()
		pub, msg := b.manage(ctx, op, input)
		if msg != "" {
			t.Fatal(msg)
		}
		b.publish(pub)
	}
	p := object{"id": "home", "name": "Home", "type": "openvpn", "configs": []object{{"id": "cfg", "name": "Demo"}}}
	state := object{"version": 2, "profiles": []object{p, {"id": "general", "type": "direct"}}}
	change("state", object{"state": state, "revision": 0})
	body := []byte("client\ndev tun\nremote demo.invalid 443\nroute 192.0.2.0 255.255.255.0\n")
	change("import", object{"profileId": "home", "configId": "cfg", "consent": true, "files": []object{{"name": "test.ovpn", "contentBase64": base64.StdEncoding.EncodeToString(body)}}})
	if b.problem != "" {
		t.Fatal("import", b.problem)
	}
	if err := a.kernel.Connect(ctx, "home"); err != nil {
		t.Fatal(err)
	}
	before, _ := a.kernel.Status("home")
	b.report(b.pub.prefs.profile("home"), "cfg", openvpn.Push{Received: true, Routes: []string{"203.0.113.0/24"}, Domains: []string{"demo.invalid"}}, b.pub.Revision)
	if b.problem != "" || !b.pub.prefs.profile("home").Configs[0].OpenVPNRulesImported {
		t.Fatal("push was not imported", b.problem)
	}
	for _, host := range []string{"192.0.2.1", "203.0.113.8", "host.demo.invalid"} {
		if r, err := a.kernel.Route(host); err != nil || r.ProfileID != "home" || r.SessionID != before.SessionID {
			t.Fatal("missing route or unexpected restart")
		}
	}
	var edit object
	if json.Unmarshal(b.pub.State, &edit) != nil {
		t.Fatal("state")
	}
	edit["profiles"].([]any)[0].(object)["routing"].(object)["proxy"] = []string{}
	change("state", object{"state": edit, "revision": b.pub.Revision})
	b.report(b.pub.prefs.profile("home"), "cfg", openvpn.Push{Received: true, Routes: []string{"203.0.113.0/24"}}, b.pub.Revision)
	if r, _ := a.kernel.Route("203.0.113.8"); r.Action != core.Direct {
		t.Fatal("reintroduced a deleted rule")
	}
	if _, err := os.Lstat(filepath.Join(home, ".hvpn")); !os.IsNotExist(err) {
		t.Fatal("legacy store touched")
	}
}

// Replace just the HTTP fetch in a temporary importer. Exercise the service
// queue, persisted private snapshot, driver lookup and public result keys.
func TestDetachedSubscription(t *testing.T) {
	program := t.TempDir()
	if err := os.CopyFS(program, os.DirFS("../../macos/Management")); err != nil {
		t.Fatal(err)
	}
	fake := `
def fetch_subscription_bytes(url):
    import uuid
    return ('vless://'+str(uuid.uuid4())+'@example.org:443?security=tls&type=tcp#Local').encode()
`
	f, err := os.OpenFile(filepath.Join(program, "subscription_catalog.py"), os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString(fake); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	a := &controller{service: true, runtime: catalog.Runtime{Direct: echoDialer{}, CheckAddress: "localhost:443",
		XrayNetwork: func() (string, []string) { attempts.Add(1); return "", nil }}}
	defer a.close()
	b := newBoard(t.Context(), a, t.TempDir(), program)
	token := rand.Text()
	call, run := panelClient(t, a, token)
	sid := "src-lab"
	run(object{"action": "save-source", "configId": sid, "create": true, "name": "Detached", "url": "https://example.org/" + token})
	run(object{"action": "save-source", "configId": sid, "name": "Renamed"})
	run(object{"action": "refresh-source", "configId": sid})
	state := call("state", nil)["state"].(object)
	src := state["sourceLibrary"].([]any)[0].(object)
	if src["name"] != "Renamed" || len(src["users"].([]any)) != 0 || len(state["profiles"].([]any)) != 1 {
		t.Fatal("wrong catalog")
	}
	node := src["servers"].([]any)[0].(object)["id"].(string)
	for _, target := range []string{"", node} {
		result, msg := b.pingSource(t.Context(), sid, target)
		if msg == "" || result["checkedCount"] != 1 || result["availableCount"] != 0 {
			t.Fatal("offline probe")
		}
	}
	if attempts.Load() != 2 || b.activated() || a.tun != nil {
		t.Fatal("driver or routing side effects", attempts.Load())
	}
	probes := call("state", nil)["runtime"].(object)["serverProbes"].(object)
	if len(probes) != 1 || probes["source:"+sid+":"+node].(object)["status"] != "error" {
		t.Fatal("no standalone result")
	}
	peer := make([]byte, 32)
	rand.Read(peer)
	saved := call("create-source", object{"kind": "wireguard", "configId": "src-home", "name": "Home",
		"custom": object{"host": "test.invalid", "ip": "10.77.0.2", "dns": "10.77.0.1", "port": 51820, "key": base64.StdEncoding.EncodeToString(peer)}})
	keys, ok := saved["readiness"].(object)["sourcePublicKeys"].(object)
	if !ok || keys["src-home"] == nil || len(saved["state"].(object)["profiles"].([]any)) != 1 || b.activated() || a.tun != nil {
		t.Fatal("missing standalone WireGuard key or changed routing")
	}
}
