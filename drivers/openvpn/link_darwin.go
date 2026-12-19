package openvpn

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"sync"
	"syscall"
	"time"

	"hvpn/core"
)

var tun = regexp.MustCompile("^utun[0-9]+$")

// SystemLink uses interface-scoped host routes, never an unscoped route,
// a default route or a system DNS change. Requires an authorized host.
func SystemLink(info Interface) (Link, error) {
	if !tun.MatchString(info.Name) || !info.Local.IsValid() {
		return nil, core.ErrBinding
	}
	iface, err := net.InterfaceByName(info.Name)
	if err != nil {
		return nil, core.ErrBinding
	}
	link := &darwinLink{info: info, index: iface.Index, owned: map[netip.Addr]bool{}}
	if !link.current() {
		return nil, core.ErrBinding
	}
	return link, nil
}

type darwinLink struct {
	info  Interface
	index int
	mu    sync.Mutex
	owned map[netip.Addr]bool
}

func (l *darwinLink) current() bool {
	iface, err := net.InterfaceByIndex(l.index)
	if err != nil || iface.Name != l.info.Name || iface.Flags&net.FlagUp == 0 {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		ip, _, err := net.ParseCIDR(a.String())
		if err == nil && ip.Equal(net.IP(l.info.Local.AsSlice())) {
			return true
		}
	}
	return false
}

func (l *darwinLink) routeArgs(op string, ip netip.Addr) []string {
	args := []string{"-n", op}
	if ip.Is6() {
		args = append(args, "-inet6")
	}
	return append(args, "-ifscope", l.info.Name, "-host", ip.String(), "-interface", l.info.Name)
}

func (l *darwinLink) change(ctx context.Context, op string, ip netip.Addr) error {
	args := l.routeArgs(op, ip)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/sbin/route", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	return cmd.Run()
}

func (l *darwinLink) dialIP(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error) {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() {
		return nil, core.ErrBinding
	}
	l.mu.Lock()
	if l.owned == nil || !l.current() {
		l.mu.Unlock()
		return nil, core.ErrBinding
	}
	if !l.owned[ip] {
		if err := l.change(ctx, "add", ip); err != nil {
			l.mu.Unlock()
			return nil, core.ErrBinding
		}
		l.owned[ip] = true
	}
	l.mu.Unlock()
	dialer := net.Dialer{Control: func(network, address string, raw syscall.RawConn) error {
		var sockErr error
		err := raw.Control(func(fd uintptr) {
			if ip.Is4() {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, l.index)
			} else {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF, l.index)
			}
		})
		if err != nil || sockErr != nil || !l.current() {
			return core.ErrBinding
		}
		return nil
	}}
	return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
}

func (l *darwinLink) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, core.ErrDestination
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return l.dialIP(ctx, network, ip, port)
	}
	if len(l.info.DNS) == 0 {
		return nil, core.ErrBinding
	}
	// Use only resolvers announced on this tunnel. Never fall back to another
	// profile or to the default resolver on a DNS or connect error.
	for _, server := range l.info.DNS {
		resolver := net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, transport, _ string) (net.Conn, error) {
			return l.dialIP(ctx, transport, server, "53")
		}}
		family := "ip"
		if l.info.IPMode == "ipv4" || l.info.IPMode == "ipv6" {
			family += l.info.IPMode[3:]
		}
		ips, err := resolver.LookupNetIP(ctx, family, host)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if c, err := l.dialIP(ctx, network, ip, port); err == nil {
				return c, nil
			}
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, core.ErrBinding
}

func (l *darwinLink) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var result error
	for ip := range l.owned {
		if !l.current() {
			break
		}
		if err := l.change(context.Background(), "delete", ip); err != nil {
			result = core.ErrCleanup
		}
	}
	l.owned = nil
	return result
}
