package openvpn

import (
	"net/netip"
	"slices"
	"testing"
)

func TestOverlappingHostRoutesRemainScoped(t *testing.T) {
	for _, name := range []string{"utun11", "utun12"} {
		l := &darwinLink{info: Interface{Name: name}}
		for _, host := range []string{"10.1.1.2", "2001:db8::1"} {
			ip := netip.MustParseAddr(host)
			for _, op := range []string{"add", "delete"} {
				want := []string{"-n", op}
				if ip.Is6() {
					want = append(want, "-inet6")
				}
				want = append(want, "-ifscope", name, "-host", host, "-interface", name)
				if !slices.Equal(l.routeArgs(op, ip), want) {
					t.Fatal("unscoped route")
				}
			}
		}
	}
}
