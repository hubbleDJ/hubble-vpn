package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"hvpn/core"
	"hvpn/internal/packet"
)

// Convert raw Android TUN frames to the AF prefix expected by the shared stack.
type tun struct{ *os.File }

func (t tun) Read(b []byte) (int, error) {
	for {
		n, e := t.File.Read(b[4:])
		if e != nil {
			return 0, e
		}
		if n == 0 {
			continue
		}
		switch b[4] >> 4 {
		case 4:
			binary.BigEndian.PutUint32(b, 2)
		case 6:
			binary.BigEndian.PutUint32(b, 30)
		default:
			continue
		}
		return n + 4, nil
	}
}
func (t tun) Write(b []byte) (int, error) {
	if len(b) < 5 {
		return 0, io.ErrShortBuffer
	}
	n, e := t.File.Write(b[4:])
	return n + 4, e
}

// All sockets of Hvpn's UID are excluded from its own VPN by VpnService.
// Use only resolvers from the current physical network, including for endpoint lookup.
type uplink struct {
	net.Dialer
	servers atomic.Value
}

func (u *uplink) update(list []string) {
	var addrs []string
	for _, v := range list {
		addr, err := netip.ParseAddr(v)
		if err == nil && v != packet.DNS && !addr.IsUnspecified() {
			addrs = append(addrs, net.JoinHostPort(v, "53"))
		}
	}
	u.servers.Store(addrs)
}
func (u *uplink) resolver(ctx context.Context, network, _ string) (net.Conn, error) {
	for _, address := range u.servers.Load().([]string) {
		c, e := u.DialContext(ctx, network, address)
		if e == nil {
			return c, nil
		}
	}
	return nil, core.ErrNoDirect
}
func (u *uplink) LookupPeer(ctx context.Context, host string) ([]string, error) {
	resolver := &net.Resolver{PreferGo: true, Dial: u.resolver}
	return resolver.LookupHost(ctx, host)
}

func (u *uplink) query(ctx context.Context, network string, q []byte) ([]byte, error) {
	for _, address := range u.servers.Load().([]string) {
		c, e := u.DialContext(ctx, network, address)
		if e != nil {
			continue
		}
		if network == "tcp" {
			c = packet.Framed{Conn: c}
		}
		until, _ := ctx.Deadline()
		c.SetDeadline(minTime(until, time.Now().Add(2300*time.Millisecond)))
		if _, e = c.Write(q); e == nil {
			b := make([]byte, 65535)
			n, e := c.Read(b)
			c.Close()
			if e == nil {
				return b[:n], nil
			}
		} else {
			c.Close()
		}
	}
	return nil, core.ErrNoDirect
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
