package desktop

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func entry(raw, name string) systemRoute {
	return systemRoute{prefix: netip.MustParsePrefix(raw), name: name}
}

func TestUplinkPreflight(t *testing.T) {
	for _, name := range []string{"en0", "utun99", "utun3", "lo0", ""} {
		run := func(_ context.Context, exe string, args ...string) (string, error) {
			if exe == "/usr/sbin/scutil" {
				return "resolver #1\n nameserver[0] : 192.0.2.9\nresolver #2\n nameserver[0] : 10.1.1.1\n", nil
			}
			if exe != "/sbin/route" || !strings.HasPrefix(strings.Join(args, " "), "-n get -ifscope en0 ") {
				t.Fatal("preflight tried to change routes")
			}
			return "interface: " + name, nil
		}
		u, e := inspectNetwork(t.Context(), run, routeTable{entry("0.0.0.0/0", "en0")})
		if (name == "en0") != (e == nil) {
			t.Fatal(name, e)
		}
		if e == nil && (len(u.DNS) != 1 || u.DNS[0] != "192.0.2.9") {
			t.Fatal("mixed supplemental resolvers")
		}
	}
}

func TestScopedUplinkWithOtherVPN(t *testing.T) {
	physical := entry("0.0.0.0/0", "en3")
	physical.scoped = true
	table := routeTable{entry("0.0.0.0/0", "utun7"), physical}
	const dns = "resolver #1\n nameserver[0] : 127.0.0.1\n nameserver[1] : 198.18.0.2\nresolver #2\n nameserver[0] : 10.8.0.1\n if_index : 22 (utun7)\n"
	for _, scoped := range []bool{false, true} {
		run := func(_ context.Context, exe string, args ...string) (string, error) {
			switch exe {
			case "/sbin/route":
				if args[1] != "get" || args[2] != "-ifscope" || args[3] != "en3" {
					t.Fatal("expected scoped lookups")
				}
				return "interface: en3", nil
			case "/usr/sbin/scutil":
				if scoped {
					return dns + "resolver #3\n nameserver[0] : 192.0.2.2\n if_index : 5 (en3)\n", nil
				}
				return dns, nil
			case "/usr/sbin/ipconfig":
				if scoped || strings.Join(args, " ") != "getoption en3 domain_name_server" {
					t.Fatal("unexpected fallback")
				}
				return "192.0.2.2", nil
			}
			t.Fatal("unexpected command")
			return "", errDNS
		}
		u, e := inspectNetwork(t.Context(), run, table)
		if e != nil || u.Name != "en3" || len(u.DNS) != 1 || u.DNS[0] != "192.0.2.2" {
			t.Fatal("used the other VPN's DNS", e)
		}
		if _, e := inspectNetwork(t.Context(), run, table[:1]); e != errUplink {
			t.Fatal("tunneled uplink accepted")
		}
	}
}

func TestTakeoverRoutes(t *testing.T) {
	scoped := entry("::/0", "utun2")
	scoped.scoped = true
	base := routeTable{entry("0.0.0.0/0", "en0"), scoped, entry("10.0.0.0/8", "utun4"), entry("203.0.113.0/24", "utun4")}
	if len(base.peers("")) != 0 {
		t.Fatal("idle or scoped interfaces triggered a notice")
	}
	split := routeTable{entry("0.0.0.0/1", "utun5"), entry("128.0.0.0/1", "utun5"), entry("::/1", "utun5"), entry("8000::/1", "utun5")}
	var staircase routeTable
	for i := 1; i <= 8; i++ {
		staircase = append(staircase, entry(fmt.Sprintf("%d.0.0.0/%d", 256>>i, i), "utun99"), entry(fmt.Sprintf("%x::/%d", 65536>>i, i), "utun99"))
	}
	for _, tc := range []struct {
		name string
		peer routeTable
		size int
	}{
		{"no competitor", nil, 16}, {"split defaults", split, 18}, {"variable prefixes", staircase, 32}, {"overlapping clients", append(staircase, split...), 32},
		{"deep split", routeTable{entry("1.16.0.0/12", "utun6")}, 21},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := append(base, tc.peer...)
			plan, err := table.plan()
			if err != nil || len(plan) != tc.size {
				t.Fatalf("plan size %d, err %v", len(plan), err)
			}
			for _, p := range plan {
				if p.Addr().AsSlice()[0] == 0 {
					t.Fatal("covered a protected Darwin prefix", p)
				}
				for _, q := range tc.peer {
					if p.Overlaps(q.prefix) && p.Bits() <= q.prefix.Bits() {
						t.Fatal("insufficient priority", p, q.prefix)
					}
				}
			}
			// A competing /12 can produce /13s. Visit every /13.
			for i := 0; i < 8192; i++ {
				for _, addr := range []netip.Addr{netip.AddrFrom4([4]byte{byte(i >> 5), byte(i << 3)}), netip.AddrFrom16([16]byte{byte(i >> 5), byte(i << 3)})} {
					hits := 0
					for _, p := range plan {
						if p.Contains(addr) {
							hits++
						}
					}
					if (i < 32 && hits != 0) || (i >= 32 && hits != 1) {
						t.Fatal("gap or overlap", addr)
					}
				}
			}
			original := len(table)
			for _, p := range plan {
				table = append(table, systemRoute{prefix: p, name: "utun8"})
			}
			if !table.owns("utun8", plan) || table[:len(table)-1].owns("utun8", plan) {
				t.Fatal("incorrect ownership")
			}
			if append(table, entry("2.0.0.0/10", "utun7")).owns("utun8", plan) {
				t.Fatal("missed loss of priority")
			}
			if len(table.peers("utun8")) != len(table[:original].peers("")) {
				t.Fatal("reported own tunnel")
			}
		})
	}
}

func TestProtectedRouteLimits(t *testing.T) {
	plan, err := routeTable{}.plan()
	if err != nil {
		t.Fatal(err)
	}
	for _, zero := range []string{"0.0.0.0/1", "0.0.0.0/8", "::/1", "::/8"} {
		err := installRoutes(t.Context(), func(context.Context, string, ...string) (string, error) {
			t.Fatal("unsafe plan was partially installed")
			return "", nil
		}, "utun8", append(plan, netip.MustParsePrefix(zero)))
		if err != errRoute {
			t.Fatal("accepted", zero)
		}
	}
	var crowded routeTable
	for i := 0; i < 128; i++ {
		crowded = append(crowded, entry(fmt.Sprintf("%d.%d.0.0/12", 32+i/16, i%16*16), "utun7"))
	}
	if _, err := crowded.plan(); err != errRoute {
		t.Fatal("unbounded takeover")
	}
}

func TestRouteOwnership(t *testing.T) {
	plan, _ := routeTable{}.plan()
	for failAt := 0; failAt <= len(plan); failAt++ {
		count := 0
		run := func(_ context.Context, exe string, args ...string) (string, error) {
			if exe != "/sbin/route" || args[1] != "add" || !strings.HasSuffix(strings.Join(args, " "), "-net "+plan[count].String()+" -interface utun8") {
				t.Fatal("changed a foreign route")
			}
			if count == failAt {
				return "", errRoute
			}
			count++
			return "add net: gateway utun8", nil
		}
		if err := installRoutes(t.Context(), run, "utun8", plan); (err == nil) != (failAt == len(plan)) || count != failAt {
			t.Fatal(failAt, count, err)
		}
	}
}

func TestPeerNames(t *testing.T) {
	run := func(_ context.Context, exe string, args ...string) (string, error) {
		switch exe {
		case "/usr/sbin/netstat":
			return "kctl 0 0 0 0 0 0 Helper:101 00000 0 0 0 0 1 0 0 6 5 com.apple.net.utun_control\n" +
				"kctl 0 0 0 0 0 0 xray:102 00000 0 0 0 0 1 0 0 33 5 com.apple.net.utun_control\n", nil
		case "/bin/ps":
			if args[1] == "102" {
				return "/private/var/run/h_vpn-501-session-test/xray\n", nil
			}
			return "/Applications/Example VPN.app/Contents/MacOS/Example", nil
		case "/usr/sbin/scutil":
			if args[1] == "list" {
				return "* (Connected) 12345678-0000-1111-2222-123456789012 VPN (demo) \"Demo\" [VPN:demo]", nil
			}
			return "InterfaceName : utun12", nil
		}
		t.Fatal("unexpected command")
		return "", errRoute
	}
	if got := vpnOwners(t.Context(), run, []string{"utun5", "utun7", "utun12", "utun32"}); got != "Example VPN (utun5), utun7, Demo (utun12), Hvpn · прежняя версия (utun32)" {
		t.Fatal(got)
	}
}

// Explicitly opt in to a read-only check on a Mac. Never create an
// interface, change DNS, install routes, or send network traffic.
func TestReadOnlyRoutePlan(t *testing.T) {
	if os.Getenv("HVPN_READ_ONLY_PREFLIGHT") != "1" {
		t.Skip("live route inspection disabled")
	}
	table, err := readRoutes()
	if err != nil {
		t.Fatal(err)
	}
	u, err := inspectNetwork(t.Context(), command, table)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := table.plan()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("uplink %s; %d DNS; %d planned prefixes; peer %s", u.Name, len(u.DNS), len(plan), vpnOwners(t.Context(), command, table.peers("")))
}
