package custom

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"hvpn/core"
)

// Use exactly one connected UDP socket on the physical uplink. The default
// WireGuard bind would send its own packets back into the desktop capture.
type peerBind struct {
	socket net.Conn
	peer   netip.AddrPort
	opened bool // serialized by device.BindUpdate / BindClose
}

func (b *peerBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if s != b.peer.String() {
		return nil, core.ErrConfig
	}
	return &conn.StdNetEndpoint{AddrPort: b.peer}, nil
}
func (b *peerBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	local, err := netip.ParseAddrPort(b.socket.LocalAddr().String())
	if err != nil {
		return nil, 0, err
	}
	b.opened = true
	read := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, err := b.socket.Read(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &conn.StdNetEndpoint{AddrPort: b.peer}
		return 1, nil
	}
	return []conn.ReceiveFunc{read}, local.Port(), nil
}
func (b *peerBind) Close() error {
	if !b.opened {
		return nil
	}
	b.opened = false
	return b.socket.Close()
}
func (*peerBind) SetMark(uint32) error { return nil }
func (*peerBind) BatchSize() int       { return 1 }
func (b *peerBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	for _, buf := range bufs {
		if _, err := b.socket.Write(buf); err != nil {
			return err
		}
	}
	return nil
}

type homeSession struct {
	*netstack.Net
	dev wgDevice
}

func (s *homeSession) Done() <-chan struct{} { return s.dev.Wait() }
func (s *homeSession) Close() error          { s.dev.Close(); return nil }

// Never log or publish the device dump. Discard key material immediately.
func (s *homeSession) lastHandshake() int64 {
	var buf bytes.Buffer
	if s.dev.IpcGetOperation(&buf) != nil {
		return 0
	}
	defer clear(buf.Bytes())
	_, tail, ok := bytes.Cut(buf.Bytes(), []byte("\nlast_handshake_time_sec="))
	if !ok {
		return 0
	}
	secs, _, _ := bytes.Cut(tail, []byte("\n"))
	ts, _ := strconv.ParseInt(string(secs), 10, 64)
	return ts
}
func (s *homeSession) watch() {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-s.Done():
			return
		case <-tick.C:
			if time.Since(time.Unix(s.lastHandshake(), 0)) > 4*time.Minute {
				s.dev.Close()
				return
			}
		}
	}
}

func (p Profile) home(ctx context.Context, d core.Dialer, addr string) (core.Session, error) {
	socket, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	remote, err := netip.ParseAddrPort(socket.RemoteAddr().String())
	if err != nil {
		socket.Close()
		return nil, core.ErrBinding
	}
	mtu := p.MTU
	if mtu == 0 {
		mtu = 1280
	}
	addresses, dns := p.Addresses, p.DNSList
	if len(addresses) == 0 {
		addresses = []netip.Addr{netip.MustParseAddr(p.IP)}
	}
	if len(dns) == 0 {
		dns = []netip.Addr{netip.MustParseAddr(p.DNS)}
	}
	tun, stack, err := netstack.CreateNetTUN(addresses, dns, mtu)
	if err != nil {
		socket.Close()
		return nil, core.ErrEngine
	}
	var dev wgDevice
	bind := &peerBind{socket: socket, peer: remote}
	awg, _, err := p.AWGConfig()
	if err != nil {
		tun.Close()
		socket.Close()
		return nil, err
	}
	if awg != "" {
		dev = awgClient(tun, bind)
	} else {
		dev = device.NewDevice(tun, bind, device.NewLogger(device.LogLevelSilent, ""))
	}
	s := &homeSession{Net: stack, dev: dev}
	pub, _ := base64.StdEncoding.DecodeString(p.Key)
	// Imported peer restrictions still apply after the core selects this route.
	var settings strings.Builder
	settings.WriteString(awg)
	keepalive := 25
	if p.Keepalive != nil {
		keepalive = *p.Keepalive
	}
	fmt.Fprintf(&settings, "private_key=%x\npublic_key=%x\nendpoint=%s\npersistent_keepalive_interval=%d\n", p.Seed, pub, remote, keepalive)
	if len(p.AllowedIPs) == 0 {
		if addresses[0].Is4() {
			settings.WriteString("allowed_ip=0.0.0.0/0\n")
		} else {
			settings.WriteString("allowed_ip=::/0\n")
		}
	}
	for _, prefix := range p.AllowedIPs {
		fmt.Fprintf(&settings, "allowed_ip=%s\n", prefix.Masked())
	}
	cfg := settings.String()
	if len(p.PresharedKey) > 0 {
		cfg += fmt.Sprintf("preshared_key=%x\n", p.PresharedKey)
	}
	if dev.IpcSet(cfg) != nil || dev.Up() != nil {
		dev.Close()
		socket.Close()
		return nil, core.ErrConfig
	}
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			dev.Close()
			return nil, ctx.Err()
		case <-dev.Wait():
			return nil, core.ErrLost
		case <-tick.C:
			if s.lastHandshake() > 0 {
				go s.watch()
				return s, nil
			}
		}
	}
}
