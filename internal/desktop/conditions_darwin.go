package desktop

import (
	"context"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"strings"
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
	return func(ctx context.Context, rules []homenet.Filter, wifi wifiInfo) (homenet.Network, bool) {
		mu.Lock()
		defer mu.Unlock()
		var n homenet.Network
		routes, err := readRoutes()
		name, gateway := physicalLAN(routes)
		if err != nil || name == "" {
			key = ""
			return n, false
		}
		if name == wifi.Interface {
			n.SSID = wifi.SSID
		}
		if !gateway.IsPrivate() {
			key = ""
			return n, true
		}
		nic, err := net.InterfaceByName(name)
		if err != nil {
			key = ""
			return n, false
		}
		addrs, err := nic.Addrs()
		if err != nil {
			return n, false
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
		if link == "" {
			key = ""
			return n, true
		}
		n.Gateway, n.Subnet, _ = strings.Cut(link, "|")
		n.MAC = gatewayMAC(nic.Index, gateway)
		if rules != nil && !homenet.NeedsCertificate(rules, n) {
			key = ""
			return n, true
		}
		current := name + "|" + local + "|" + link + "|" + n.MAC + "|" + n.SSID
		if rules == nil || key != current || !time.Now().Before(until) {
			u := uplink{Name: name, Index: nic.Index, DNS: []string{gateway.String()}}
			pin = strings.TrimPrefix(homenet.Identify(ctx, link, u.dialer().DialContext), link+"|")
			key = current
			until = time.Now().Add(12 * time.Second)
			if pin == "" {
				until = time.Now().Add(2 * time.Second)
			}
			if n.MAC == "" {
				n.MAC = gatewayMAC(nic.Index, gateway)
			}
		}
		n.Certificate = pin
		return n, true
	}
}

func gatewayMAC(index int, gateway netip.Addr) string {
	raw, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return ""
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return ""
	}
	for _, msg := range msgs {
		m, ok := msg.(*route.RouteMessage)
		if !ok || m.Index != index || m.Flags&unix.RTF_LLINFO == 0 || len(m.Addrs) <= unix.RTAX_GATEWAY || routeAddress(m.Addrs[unix.RTAX_DST]) != gateway {
			continue
		}
		if a, ok := m.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr); ok && len(a.Addr) == 6 && a.Addr[0]&1 == 0 {
			mac := net.HardwareAddr(a.Addr).String()
			if mac != "00:00:00:00:00:00" {
				return mac
			}
		}
	}
	return ""
}
