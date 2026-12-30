package desktop

import (
	"context"
	"hvpn/core"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestHomeNetworkProbe(t *testing.T) {
	if os.Getenv("HVPN_TEST_LOCAL_GATEWAY") != "1" {
		t.Skip("requires local HTTPS router")
	}
	probe := newNetworkProbe()
	identity, online := probe(t.Context(), nil)
	if !online || identity == "" {
		t.Fatal("did not detect a physical LAN with an HTTPS gateway")
	}
	if next, _ := newNetworkProbe()(t.Context(), []string{"away|" + identity}); next != identity {
		t.Fatal("different router on repeat")
	}
}

func TestPhysicalLAN(t *testing.T) {
	routes := routeTable{entry("0.0.0.0/0", "utun98"), entry("0.0.0.0/0", "en2"), entry("0.0.0.0/0", "en1")}
	routes[1].scoped = true
	routes[2].gateway = netip.MustParseAddr("192.168.10.1")
	if name, gw := physicalLAN(routes); name != "en1" || gw != routes[2].gateway {
		t.Fatal(name, gw)
	}
}

func TestHomeTransitions(t *testing.T) {
	a := fixture(t)
	b := newBoard(t.Context(), a, t.TempDir(), "unused")
	if err := os.Mkdir(b.dir, 0700); err != nil {
		t.Fatal(err)
	}
	home := "192.168.10.1|192.168.10.0/24|" + strings.Repeat("a", 64)
	b.pub = publication{State: []byte("{}"), Geo: object{}, prefs: preferences{Profiles: []profile{
		{ID: "imported", Type: "openvpn", AutoConnect: true},
		{ID: "home", Type: "openvpn", AutoConnect: true, NetworkRule: "away|" + home},
		{ID: core.General, Type: "direct"},
	}}}
	b.probeHome = func(context.Context, []string) (string, bool) { return home, true }
	_, run := panelClient(t, a, "")
	run(object{"action": "start-routing", "profileId": core.General})
	waitProfiles(t, a, "idle", "idle", "connected")
	change := func(identity string, online bool) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.reconcileNetwork(identity, online, false)
		if !b.waitAuth["imported"] || !b.wanted[core.General] {
			t.Fatal("unrelated profiles changed")
		}
		if b.wanted["home"] && !b.busy("disconnect", "home") {
			b.startWanted(b.pub.prefs.profile("home"), true)
		}
	}
	change("", false)
	waitProfiles(t, a, "idle", "idle", "connected")
	change("", true)
	waitProfiles(t, a, "idle", "connected", "connected")
	run(object{"action": "disconnect", "profileId": "home"})
	change("", true)
	waitProfiles(t, a, "idle", "idle", "connected")
	change(home, true)
	change("", true)
	waitProfiles(t, a, "idle", "connected", "connected")
	change(home, true)
	waitProfiles(t, a, "idle", "idle", "connected")
	run(object{"action": "stop-routing", "profileId": core.General})
}
