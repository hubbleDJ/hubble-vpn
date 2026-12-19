package desktop

import (
	"context"
	"errors"
	"hvpn/core"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestExitChanges(t *testing.T) {
	now := time.Unix(100, 0)
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	var x exitStats
	x.selectNode(core.Status{SessionID: 1, NodeID: "one"}, now)
	x.record(a, now)
	x.record(a, now.Add(time.Second))
	x.selectNode(core.Status{SessionID: 2, NodeID: "two"}, now.Add(time.Minute))
	if x.summary(now.Add(time.Minute), false)["ip"] != nil {
		t.Fatal("previous session address")
	}
	x.record(a, now.Add(time.Minute))
	x.selectNode(core.Status{SessionID: 3, NodeID: "two"}, now.Add(90*time.Second))
	x.record(netip.Addr{}, now.Add(90*time.Second))
	if x.summary(now.Add(91*time.Second), false)["ip"] != nil {
		t.Fatal("stale address after failed check")
	}
	x.record(b, now.Add(2*time.Minute))
	if x.servers.changes != 1 || x.servers.mean() != 60000 || x.addresses.changes != 1 || x.addresses.mean() != 120000 {
		t.Fatal("server and address changes conflated")
	}
	x.record(a, now.Add(3*time.Minute))
	x.record(a, now.Add(4*time.Minute))
	summary := x.summary(now.Add(4*time.Minute), false)
	if summary["changes"] != 2 || summary["observedMs"] != int64(240000) || summary["meanChangeMs"] != int64(90000) {
		t.Fatal("full observation window and average completed periods must be distinct")
	}
	if x.summary(now.Add(6*time.Minute), false)["ip"] != nil || x.addresses.mean() != 90000 || x.summary(now.Add(3*time.Minute), true)["ip"] != nil {
		t.Fatal("unexpected IP report")
	}
	x.resetIP()
	if x.ip.IsValid() || x.addresses.changes != 0 || x.servers.changes != 1 {
		t.Fatal("reset")
	}
}
func TestExitProbeValidation(t *testing.T) {
	for _, bad := range []string{"", "127.0.0.1", "10.0.0.1", "192.0.2.1\ntext", "<html>", "::1", "2001:db8::1"} {
		if parseExitIP(bad, false).IsValid() {
			t.Fatal("accepted invalid IP")
		}
	}
	if !parseExitIP("2001:db8::1", true).IsValid() || !parseExitIP("192.0.2.1\n", false).IsValid() {
		t.Fatal("bad family")
	}
	calls := 0
	ip := checkExitIP(context.Background(), "ipv6", func(_ context.Context, netw, addr string) (net.Conn, error) {
		calls++
		if addr != "api6.ipify.org:443" {
			t.Errorf("wrong endpoint %s", addr)
		}
		return nil, errors.New("offline")
	})
	if calls != 1 || ip.IsValid() {
		t.Fatal("failed dial must not fall back")
	}
}
