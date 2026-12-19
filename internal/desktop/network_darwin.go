package desktop

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"hvpn/core"
	"hvpn/internal/packet"
)

const (
	captureName = "utun98"
	dnsKey      = "State:/Network/Service/ru.hvpn.desktop-tun/DNS"
)

var physicalName = regexp.MustCompile("^(en|bridge|pdp_ip)[0-9]{1,4}$")

type uplink struct {
	Name    string
	Capture string
	Index   int
	DNS     []string
}
type runner func(context.Context, string, ...string) (string, error)

func command(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	b, err := cmd.CombinedOutput()
	return string(b), err
}
func via(ctx context.Context, run runner, ip string, scope ...string) string {
	args := []string{"-n", "get"}
	if strings.Contains(ip, ":") {
		args = append(args, "-inet6")
	}
	if len(scope) > 0 {
		args = append(args, "-ifscope", scope[0])
	}
	text, err := run(ctx, "/sbin/route", append(args, ip)...)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "interface" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Keep upstream DNS on the physical service. The first global resolver
// may be the other VPN's loopback stub or a virtual DNS address.
func dnsAddresses(raw string) []string {
	var result []string
	for _, field := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
		ip, err := netip.ParseAddr(field)
		if err == nil && ip.IsGlobalUnicast() && ip.Zone() == "" && !netip.MustParsePrefix("198.18.0.0/15").Contains(ip) {
			result = append(result, ip.String())
		}
	}
	return result
}

func physicalRoutes(ctx context.Context, run runner, name string) bool {
	return physicalName.MatchString(name) &&
		via(ctx, run, "1.1.1.1", name) == name && via(ctx, run, "149.112.112.112", name) == name
}

// Pick a physical default, including scoped defaults retained by macOS
// when a Network Extension owns the unscoped default. Verify the same
// scoped path used by the bound outbound sockets, without sending packets.
func inspectNetwork(ctx context.Context, run runner, routes routeTable) (uplink, error) {
	var u uplink
	for _, scoped := range []bool{false, true} {
		for _, r := range routes {
			if r.scoped != scoped || r.prefix.Bits() != 0 || !r.prefix.Addr().Is4() || !physicalName.MatchString(r.name) {
				continue
			}
			if physicalRoutes(ctx, run, r.name) {
				u.Name = r.name
				break
			}
		}
		if u.Name != "" {
			break
		}
	}
	if u.Name == "" {
		return u, errUplink
	}
	text, err := run(ctx, "/usr/sbin/scutil", "--dns")
	if err == nil {
		u.DNS = scopedDNS(text, u.Name, len(routes.peers("")) == 0)
	}
	if len(u.DNS) == 0 {
		if raw, e := run(ctx, "/usr/sbin/ipconfig", "getoption", u.Name, "domain_name_server"); e == nil {
			u.DNS = dnsAddresses(raw)
		}
	}
	if len(u.DNS) == 0 {
		return u, errDNS
	}
	return u, nil
}

func (u uplink) valid() bool {
	if u.Index <= 0 || !physicalName.MatchString(u.Name) || len(u.DNS) == 0 {
		return false
	}
	nic, e := net.InterfaceByIndex(u.Index)
	return e == nil && nic.Name == u.Name && nic.Flags&net.FlagUp != 0
}
func (u uplink) dialer() *net.Dialer {
	return &net.Dialer{Timeout: 20 * time.Second, Control: func(network, address string, raw syscall.RawConn) error {
		if !u.valid() {
			return core.ErrBinding
		}
		var se error
		err := raw.Control(func(fd uintptr) {
			if strings.HasSuffix(network, "6") {
				se = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, u.Index)
			} else {
				se = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, u.Index)
			}
		})
		if err != nil || se != nil {
			return core.ErrBinding
		}
		return nil
	}}
}
func (u uplink) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d := u.dialer()
	d.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, proto, _ string) (net.Conn, error) {
		return u.dialer().DialContext(ctx, proto, net.JoinHostPort(u.DNS[0], "53"))
	}}
	return d.DialContext(ctx, network, addr)
}

// Probe from the unprivileged worker using the same IP_BOUND_IF dialer as
// General. A successful OS route lookup or an answer from the LAN's DNS
// server does not prove that a bound socket can actually leave the LAN.
// No HTTP, credentials or profile data are sent. The IP literals also work
// when DNS is unavailable. A single filtered target must not stop routing.
func checkInternet(ctx context.Context, d core.Dialer) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	targets := [...]string{"1.1.1.1:443", "8.8.8.8:443", "www.apple.com:443"}
	results := make(chan error, len(targets))
	for _, target := range targets {
		go func() {
			conn, err := d.DialContext(ctx, "tcp4", target)
			if conn != nil {
				_ = conn.Close()
			} else if err == nil {
				err = errInternet
			}
			results <- err
		}()
	}
	unroutable := true
	for range targets {
		select {
		case <-ctx.Done():
			return errInternet
		case err := <-results:
			if err == nil {
				return nil
			}
			if !errors.Is(err, syscall.ENETUNREACH) && !errors.Is(err, syscall.ENETDOWN) && !errors.Is(err, core.ErrBinding) {
				unroutable = false
			}
		}
	}
	if unroutable {
		return errUplinkLost
	}
	return errInternet
}

func (u uplink) query(ctx context.Context, network string, q []byte) ([]byte, error) {
	for _, server := range u.DNS {
		if ctx.Err() != nil {
			break
		}
		c, e := u.dialer().DialContext(ctx, network, net.JoinHostPort(server, "53"))
		if e != nil {
			continue
		}
		if network == "tcp" {
			c = packet.Framed{Conn: c}
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		_, e = c.Write(q)
		if e == nil {
			buf := make([]byte, 65535)
			n, err := c.Read(buf)
			if err == nil && n >= 12 {
				stop()
				_ = c.Close()
				return buf[:n], nil
			}
		}
		stop()
		_ = c.Close()
	}
	return nil, errDNS
}

func newDevice() (*os.File, error) {
	dev, err := openDevice(99)
	if err == errConflict {
		return openDevice(0)
	}
	return dev, err
}

func openDevice(unit uint32) (*os.File, error) {
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, 2)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()
	var info unix.CtlInfo
	copy(info.Name[:], "com.apple.net.utun_control")
	if unix.IoctlCtlInfo(fd, &info) != nil {
		return nil, core.ErrBinding
	}
	// Darwin's control unit is one greater than the displayed utun index.
	if unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: unit}) != nil {
		return nil, errConflict
	}
	name, e := unix.GetsockoptString(fd, 2, 2)
	if e != nil || !strings.HasPrefix(name, "utun") || !tunnelName.MatchString(name) || unit != 0 && name != captureName || unix.SetNonblock(fd, true) != nil {
		return nil, core.ErrBinding
	}
	ok = true
	return os.NewFile(uintptr(fd), name), nil
}

func configureDevice(ctx context.Context, run runner, name string) error {
	for _, args := range [][]string{
		{name, "inet", "198.18.0.1", packet.DNS, "netmask", "255.255.255.255", "mtu", strconv.Itoa(packet.MTU), "up"},
		{name, "inet6", "fd48:7670:6e00::1", "prefixlen", "64", "alias"},
	} {
		if _, err := run(ctx, "/sbin/ifconfig", args...); err != nil {
			return core.ErrBinding
		}
	}
	return nil
}
