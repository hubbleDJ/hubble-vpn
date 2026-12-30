package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"hvpn/core"
	"hvpn/drivers/openvpn"
)

// The signed OpenVPN executable runs under Hvpn's excluded UID. Its management
// socket is private. Give each process a packet socket to its own netstack,
// never the global Android TUN or a second VpnService.
type vpnLink struct {
	socket *os.File
	device wgtun.Device
	stack  *netstack.Net
	once   sync.Once
}

func (l *vpnLink) request(c *net.UnixConn, kind, arg string, info *openvpn.Interface) error {
	answer := "ok"
	var rights []byte
	switch kind {
	case "PROTECTFD", "IFCONFIG", "IFCONFIG6", "ROUTE", "ROUTE6", "DNSDOMAIN":
	case "DNSSERVER", "DNS6SERVER":
		addr, err := netip.ParseAddr(arg)
		if err != nil || addr.IsUnspecified() || addr.IsMulticast() {
			return core.ErrBinding
		}
		info.DNS = append(info.DNS, addr)
	case "PERSIST_TUN_ACTION":
		answer = "OPEN_BEFORE_CLOSE"
	case "OPENTUN":
		if l.socket != nil {
			return core.ErrBinding
		}
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
		if err != nil {
			return core.ErrBinding
		}
		defer unix.Close(fds[1])
		unix.CloseOnExec(fds[0])
		unix.CloseOnExec(fds[1])
		if unix.SetNonblock(fds[0], true) != nil || unix.SetNonblock(fds[1], true) != nil {
			unix.Close(fds[0])
			return core.ErrBinding
		}
		l.socket = os.NewFile(uintptr(fds[0]), "vpn-packets")
		info.Name = "vpnservice-tun"
		rights = unix.UnixRights(fds[1])
	default:
		return core.ErrBinding
	}
	line := []byte(fmt.Sprintf("needok '%s' %s\n", kind, answer))
	n, _, err := c.WriteMsgUnix(line, rights, nil)
	if err != nil || n != len(line) {
		return core.ErrBinding
	}
	return nil
}
func (l *vpnLink) bind(info openvpn.Interface) (openvpn.Link, error) {
	if l.socket == nil || !info.Local.Is4() || info.IPMode == "ipv6" {
		return nil, core.ErrBinding
	}
	var dns []netip.Addr
	for _, a := range info.DNS {
		if a.Is4() {
			dns = append(dns, a)
		}
	}
	dev, stack, err := netstack.CreateNetTUN([]netip.Addr{info.Local}, dns, 1280)
	if err != nil {
		return nil, core.ErrBinding
	}
	l.device, l.stack = dev, stack
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := l.socket.Read(buf)
			if err != nil {
				return
			}
			if n < 20 || buf[0]>>4 != 4 {
				continue
			}
			if _, err = dev.Write([][]byte{bytes.Clone(buf[:n])}, 0); err != nil {
				return
			}
		}
	}()
	go func() {
		buf := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for {
			n, err := dev.Read(buf, sizes, 0)
			if err != nil || n != 1 {
				return
			}
			if _, err = l.socket.Write(buf[0][:sizes[0]]); err != nil {
				return
			}
		}
	}()
	return l, nil
}
func (l *vpnLink) Close() error {
	l.once.Do(func() {
		if l.socket != nil {
			l.socket.Close()
		}
		if l.device != nil {
			l.device.Close()
		}
	})
	return nil
}
func (l *vpnLink) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if strings.HasSuffix(network, "6") {
		return nil, core.ErrNetwork
	}
	return l.stack.DialContext(ctx, strings.TrimSuffix(network, "4")+"4", addr)
}
func (d *driver) openVPN(ctx context.Context, t core.Target, b *openvpn.Bundle) (core.Session, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, core.ErrEngine
	}
	l := new(vpnLink)
	var push openvpn.Push
	client := openvpn.Driver{
		IPMode: d.mode, Binary: filepath.Join(filepath.Dir(exe), "libopenvpn.so"),
		Lookup: func(core.Target) (openvpn.Bundle, error) { return *b, nil },
		Credentials: func(context.Context, core.Target) (string, string, error) {
			if d.login == nil {
				return "", "", core.ErrAuth
			}
			u, p := d.login.User, d.login.Password
			d.login = nil
			return u, p, nil
		},
		Bind: func(info openvpn.Interface) (openvpn.Link, error) { push = info.Push; return l.bind(info) }, NeedOK: l.request,
	}
	s, err := client.Open(ctx, t)
	if err != nil {
		l.Close()
	} else if push.Received {
		if out, ok := ctx.Value(pushKey{}).(*selectionResult); ok {
			out.PushNode = t.Node.ID
			for _, r := range push.Routes {
				out.Pushed = append(out.Pushed, "ip_cidr:"+r)
			}
			for _, domain := range push.Domains {
				out.Pushed = append(out.Pushed, "domain_suffix:"+domain)
			}
		}
	}
	return s, err
}
