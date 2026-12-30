package desktop

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"hvpn/internal/packet"
)

// Only the broker reads the route plan used to install routes. No prefix or
// network device is accepted from a panel request or a saved configuration.
type systemRoute struct {
	prefix  netip.Prefix
	name    string
	scoped  bool
	gateway netip.Addr
}
type routeTable []systemRoute

var tunnelName = regexp.MustCompile("^(utun|tun|tap|ppp|ipsec)[0-9]+$")

func routeAddress(addr route.Addr) netip.Addr {
	switch a := addr.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(a.IP)
	case *route.Inet6Addr:
		return netip.AddrFrom16(a.IP)
	}
	return netip.Addr{}
}

func readRoutes() (routeTable, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, errRoute
	}
	names := map[int]string{}
	for _, i := range ifaces {
		if i.Flags&net.FlagUp != 0 {
			names[i.Index] = i.Name
		}
	}
	var routes routeTable
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		raw, err := route.FetchRIB(family, route.RIBTypeRoute, 0)
		if err != nil {
			return nil, errRoute
		}
		msgs, err := route.ParseRIB(route.RIBTypeRoute, raw)
		if err != nil {
			return nil, errRoute
		}
		for _, msg := range msgs {
			m, ok := msg.(*route.RouteMessage)
			if !ok || names[m.Index] == "" || m.Flags&unix.RTF_UP == 0 ||
				m.Flags&(unix.RTF_HOST|unix.RTF_LOCAL|unix.RTF_WASCLONED|unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 ||
				len(m.Addrs) <= unix.RTAX_NETMASK {
				continue
			}
			dst, mask := routeAddress(m.Addrs[unix.RTAX_DST]), routeAddress(m.Addrs[unix.RTAX_NETMASK])
			ones, bits := net.IPMask(mask.AsSlice()).Size()
			if bits == 0 || bits != dst.BitLen() {
				continue
			}
			routes = append(routes, systemRoute{netip.PrefixFrom(dst, ones).Masked(), names[m.Index], m.Flags&unix.RTF_IFSCOPE != 0, routeAddress(m.Addrs[unix.RTAX_GATEWAY])})
		}
	}
	return routes, nil
}

// Preserve scoped routes, private networks and more specific split-tunnel
// destinations. Common full-tunnel installations use /0, two /1s, or a
// sequence of /1 through /8. Bound the work even for a very large table.
func (r systemRoute) competing(own string) bool {
	if r.scoped || r.name == own || !tunnelName.MatchString(r.name) || r.prefix.Bits() > 12 {
		return false
	}
	addr := r.prefix.Addr()
	return !addr.IsPrivate() && !addr.IsLinkLocalUnicast() && !addr.IsMulticast() && !addr.IsLoopback()
}

func (routes routeTable) peers(own string) []string {
	var peers []string
	for _, r := range routes {
		if r.competing(own) && !slices.Contains(peers, r.name) {
			peers = append(peers, r.name)
		}
	}
	slices.Sort(peers)
	return peers
}

const maxCaptureRoutes = 128

// Use Xray's darwinProtectedDefaultRoutes partition. Darwin looks up the
// all-zero destination as a fallback for interface-bound sockets. A TUN
// prefix with that key can break IP_BOUND_IF even with the default intact.
// Start at 1/8, 2/7, ..., 128/1 in each family, then subdivide only where
// necessary to outrank another tunnel. Never merge siblings back to zero.
func (routes routeTable) plan() ([]netip.Prefix, error) {
	split := map[netip.Prefix]bool{}
	for _, r := range routes {
		if !r.competing("") {
			continue
		}
		for p := r.prefix; p.Addr().AsSlice()[0] != 0 && !split[p]; p = netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked() {
			split[p] = true
			// Sixteen initial prefixes, each split adds one route.
			if 16+len(split) > maxCaptureRoutes {
				return nil, errRoute
			}
		}
	}
	var result []netip.Prefix
	var visit func(netip.Prefix)
	visit = func(p netip.Prefix) {
		if !split[p] {
			result = append(result, p)
			return
		}
		bit := p.Bits()
		visit(netip.PrefixFrom(p.Addr(), bit+1))
		raw := p.Addr().AsSlice()
		raw[bit/8] |= 0x80 >> uint(bit%8)
		next, _ := netip.AddrFromSlice(raw)
		visit(netip.PrefixFrom(next, bit+1))
	}
	for bits := 8; bits > 0; bits-- {
		first := byte(1 << (8 - bits))
		visit(netip.PrefixFrom(netip.AddrFrom4([4]byte{first}), bits))
		visit(netip.PrefixFrom(netip.AddrFrom16([16]byte{first}), bits))
	}
	return result, nil
}

func (routes routeTable) owns(name string, plan []netip.Prefix) bool {
	installed := make(map[netip.Prefix]bool, len(plan))
	for _, r := range routes {
		if !r.scoped && r.name == name {
			installed[r.prefix] = true
		}
	}
	for _, p := range plan {
		if !installed[p] {
			return false
		}
	}
	// A second VPN may have changed its routes during startup.
	for _, r := range routes {
		if !r.competing(name) {
			continue
		}
		for p := r.prefix; p.Bits() > 0; p = netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked() {
			if installed[p] {
				return false
			}
		}
	}
	return true
}

var routeChecks = []string{"1.1.1.1", "149.112.112.112", "2001:4860:4860::8888", "8001::1", packet.DNS}

func verifyRoutes(ctx context.Context, run runner, u uplink, plan []netip.Prefix) error {
	if !u.valid() || !physicalRoutes(ctx, run, u.Name) {
		return errUplinkLost
	}
	table, err := readRoutes()
	if err != nil || !table.owns(u.Capture, plan) {
		return errRoute
	}
	for _, check := range routeChecks {
		if via(ctx, run, check) != u.Capture {
			return errRoute
		}
	}
	return nil
}

func installRoutes(ctx context.Context, run runner, name string, plan []netip.Prefix) error {
	if len(plan) == 0 || len(plan) > maxCaptureRoutes {
		return errRoute
	}
	for _, p := range plan {
		if !p.IsValid() || p != p.Masked() || p.Addr().AsSlice()[0] == 0 {
			return errRoute
		}
	}
	for _, p := range plan {
		args := []string{"-n", "add"}
		if p.Addr().Is6() {
			args = append(args, "-inet6")
		}
		args = append(args, "-net", p.String(), "-interface", name)
		out, err := run(ctx, "/sbin/route", args...)
		if err != nil || !strings.Contains(out, "gateway "+name) {
			return errRoute
		}
	}
	return nil
}
