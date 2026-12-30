package desktop

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"hvpn/internal/homenet"
)

// Ignore utun and its synthetic addresses. Prefer the physical unscoped
// default, falling back to scoped defaults retained by macOS under a VPN.
func physicalLAN(routes routeTable) (string, netip.Addr) {
	for _, scoped := range []bool{false, true} {
		for _, r := range routes {
			if r.scoped == scoped && r.prefix.Bits() == 0 && r.prefix.Addr().Is4() && physicalName.MatchString(r.name) {
				return r.name, r.gateway
			}
		}
	}
	return "", netip.Addr{}
}

func newNetworkProbe() networkProbe {
	var mu sync.Mutex
	var key, pin string
	var until time.Time
	return func(ctx context.Context, rules []string) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		routes, err := readRoutes()
		name, gateway := physicalLAN(routes)
		if err != nil || name == "" {
			key = ""
			return "", false
		}
		if !gateway.IsPrivate() {
			key = ""
			return "", true
		}
		nic, err := net.InterfaceByName(name)
		if err != nil {
			key = ""
			return "", false
		}
		addrs, err := nic.Addrs()
		if err != nil {
			return "", false
		}
		var link, local string
		for _, addr := range addrs {
			p, err := netip.ParsePrefix(addr.String())
			if err == nil && p.Contains(gateway) {
				local = p.Addr().String()
				link = homenet.Link(gateway.String(), p.String())
				break
			}
		}
		if link == "" || !matchesLink(rules, link) {
			key = ""
			return "", true
		}
		if len(rules) > 0 && key == name+local+link && time.Now().Before(until) {
			return pin, true
		}
		u := uplink{Name: name, Index: nic.Index, DNS: []string{gateway.String()}}
		pin = homenet.Identify(ctx, link, u.dialer().DialContext)
		key = name + local + link
		until = time.Now().Add(12 * time.Second)
		if pin == "" {
			until = time.Now().Add(2 * time.Second)
		}
		return pin, true
	}
}
