package desktop

import (
	"context"
	"hvpn/core"
	"hvpn/internal/homenet"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestHomeNetworkProbe(t *testing.T) {
	if os.Getenv("HVPN_TEST_LOCAL_GATEWAY") != "1" {
		t.Skip("requires local HTTPS router")
	}
	probe := newNetworkProbe()
	identity, online := probe(t.Context(), nil, wifiInfo{})
	if !online || identity.Certificate == "" || identity.MAC == "" {
		t.Fatal("did not detect a physical LAN with an HTTPS gateway")
	}
	if next, _ := newNetworkProbe()(t.Context(), []homenet.Filter{{Network: identity, Exclude: true}}, wifiInfo{}); next != identity {
		t.Fatal("different router on repeat")
	}
}

func TestSSIDObservationExpires(t *testing.T) {
	b := newBoard(t.Context(), fixture(t), t.TempDir(), "unused")
	b.pub = publication{State: []byte("{}"), Geo: object{}, prefs: preferences{Profiles: []profile{
		{ID: "wifi", Type: "openvpn", AutoConnect: true, NetworkFilters: []homenet.Filter{{Network: homenet.Network{Name: "Work", SSID: "Office"}}}},
	}}}
	b.probeNetwork = func(_ context.Context, _ []homenet.Filter, info wifiInfo) (homenet.Network, bool) {
		return homenet.Network{SSID: info.SSID}, true
	}
	b.wifi = wifiInfo{Interface: "en0", SSID: "Office"}
	b.wifiUpdated = time.Now()
	if n, _ := b.sampleNetwork(); n.SSID != "Office" {
		t.Fatal("fresh SSID missing")
	}
	b.wifiUpdated = time.Now().Add(-time.Minute)
	if n, _ := b.sampleNetwork(); n.SSID != "" {
		t.Fatal("stale SSID reused")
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
	home := homenet.Network{Name: "a", Certificate: strings.Repeat("a", 64)}
	b.pub = publication{State: []byte("{}"), Geo: object{}, prefs: preferences{Profiles: []profile{
		{ID: "imported", Type: "openvpn", AutoConnect: true},
		{ID: "home", Type: "openvpn", AutoConnect: true, NetworkFilters: []homenet.Filter{{Network: home, Exclude: true}}},
		{ID: core.General, Type: "direct"},
	}}}
	b.probeNetwork = func(context.Context, []homenet.Filter, wifiInfo) (homenet.Network, bool) { return home, true }
	_, run := panelClient(t, a, "")
	run(object{"action": "start-routing", "profileId": core.General})
	waitProfiles(t, a, "idle", "idle", "connected")
	change := func(identity homenet.Network, online bool) {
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
	change(homenet.Network{}, false)
	waitProfiles(t, a, "idle", "idle", "connected")
	change(homenet.Network{}, true)
	waitProfiles(t, a, "idle", "connected", "connected")
	run(object{"action": "disconnect", "profileId": "home"})
	change(homenet.Network{}, true)
	waitProfiles(t, a, "idle", "idle", "connected")
	change(home, true)
	change(homenet.Network{}, true)
	waitProfiles(t, a, "idle", "connected", "connected")
	change(home, true)
	waitProfiles(t, a, "idle", "idle", "connected")
	run(object{"action": "stop-routing", "profileId": core.General})
}
