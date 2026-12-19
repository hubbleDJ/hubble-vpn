// Package desktop hosts the user-side core and the narrow OpenVPN broker.
// All local sockets use a root-owned parent directory on macOS.
package desktop

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"hvpn/core"
	"hvpn/drivers/openvpn"
	"hvpn/internal/packet"
)

// The broker never accepts an executable, filesystem path, command line,
// route command, or interface from its client. OpenVPN revalidates the
// in-memory bundle and discovers its interface via its management channel.
type tunnelRequest struct {
	ID                   string
	Open                 *openvpn.Bundle
	User, Password, Mode string
	Destination          string
	Capture, UDP, Report bool
}

type broker struct {
	binary, secret string
	capturing      atomic.Bool
	begin          func(context.Context, *net.UnixConn)
	mu             sync.Mutex
	live           map[string]core.Session
}

const (
	ready byte = iota + 1
	denied
	invalid
	unavailable
	linkFailed
	rejected
	conflict
	noRoute
	noDNS
	dnsSetupFailed
	dnsPriorityLost
	dnsReadFailed
	noUplink
	uplinkLost
)

var errConflict = errors.New("another tunnel is active")
var errDNS = errors.New("upstream DNS unavailable")
var errDNSSetup = errors.New("temporary resolver unavailable")
var errDNSPriority = errors.New("another default resolver has priority")
var errDNSRead = errors.New("cannot inspect system DNS")
var errRoute = errors.New("system route unavailable")
var errUplink = errors.New("physical IPv4 route unavailable")
var errUplinkLost = errors.New("physical route lost with capture active")
var errInternet = errors.New("physical TCP connectivity check failed")

func writeFailure(c net.Conn, err error) {
	code := rejected
	switch {
	case errors.Is(err, errConflict):
		code = conflict
	case errors.Is(err, errDNS):
		code = noDNS
	case errors.Is(err, errDNSSetup):
		code = dnsSetupFailed
	case errors.Is(err, errDNSPriority):
		code = dnsPriorityLost
	case errors.Is(err, errDNSRead):
		code = dnsReadFailed
	case errors.Is(err, errRoute):
		code = noRoute
	case errors.Is(err, errUplink):
		code = noUplink
	case errors.Is(err, errUplinkLost):
		code = uplinkLost
	case errors.Is(err, core.ErrAuth):
		code = denied
	case errors.Is(err, core.ErrConfig):
		code = invalid
	case errors.Is(err, core.ErrEngine):
		code = unavailable
	case errors.Is(err, core.ErrBinding):
		code = linkFailed
	}
	_, _ = c.Write([]byte{code})
}

func (b *broker) serve(ctx context.Context, c net.Conn, authenticated func()) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(45 * time.Second))
	key := make([]byte, len(b.secret))
	if b.secret == "" {
		return
	}
	if _, err := io.ReadFull(c, key); err != nil || subtle.ConstantTimeCompare(key, []byte(b.secret)) != 1 {
		return
	}
	authenticated() // Only pending handshakes consume admission slots.
	var r tunnelRequest
	if json.NewDecoder(io.LimitReader(c, 48<<20)).Decode(&r) != nil || len(r.ID) < 20 || len(r.ID) > 64 {
		return
	}
	if r.Capture {
		if uc, ok := c.(*net.UnixConn); ok && b.begin != nil {
			b.begin(ctx, uc)
		}
		return
	}
	if r.Open == nil {
		b.mu.Lock()
		session := b.live[r.ID]
		b.mu.Unlock()
		host, port, err := net.SplitHostPort(r.Destination)
		p, e := strconv.ParseUint(port, 10, 16)
		if session == nil || err != nil || host == "" || len(host) > 253 || e != nil || p == 0 {
			return
		}
		dial, cancel := context.WithTimeout(ctx, 25*time.Second)
		network := "tcp"
		if r.UDP {
			network = "udp"
		}
		remote, err := session.DialContext(dial, network, r.Destination)
		cancel()
		if err != nil {
			writeFailure(c, err)
			return
		}
		defer remote.Close()
		if _, err := c.Write([]byte{ready}); err != nil {
			return
		}
		_ = c.SetDeadline(time.Time{})
		if r.UDP {
			packet.Datagrams(packet.Framed{Conn: c}, remote, 90*time.Second)
		} else {
			packet.Streams(c, remote)
		}
		return
	}
	if r.Mode != "" && r.Mode != "auto" && r.Mode != "ipv4" && r.Mode != "ipv6" {
		return
	}
	lifetime, stop := context.WithCancel(ctx)
	defer stop()
	// The control connection is a lease. Closing it during setup cancels Open.
	_ = c.SetReadDeadline(time.Time{})
	go func() { var one [1]byte; _, _ = c.Read(one[:]); stop() }()
	var push openvpn.Push
	d := openvpn.Driver{Binary: b.binary, IPMode: r.Mode, Bind: func(info openvpn.Interface) (openvpn.Link, error) {
		push = info.Push
		return openvpn.SystemLink(info)
	},
		Lookup:      func(core.Target) (openvpn.Bundle, error) { return *r.Open, nil },
		Credentials: func(context.Context, core.Target) (string, string, error) { return r.User, r.Password, nil },
	}
	setup, cancel := context.WithTimeout(lifetime, 35*time.Second)
	s, err := d.Open(setup, core.Target{})
	cancel()
	r.User, r.Password, r.Open = "", "", nil
	if err != nil {
		writeFailure(c, err)
		return
	}
	defer s.Close()
	b.mu.Lock()
	if b.live[r.ID] != nil {
		b.mu.Unlock()
		return
	}
	b.live[r.ID] = s
	b.mu.Unlock()
	defer func() { b.mu.Lock(); delete(b.live, r.ID); b.mu.Unlock() }()
	if _, err := c.Write([]byte{ready}); err != nil {
		return
	}
	if r.Report && json.NewEncoder(c).Encode(push) != nil {
		return
	}
	select {
	case <-s.Done():
	case <-lifetime.Done():
	}
}

type tunnelClient struct {
	path, secret string
}

func (b tunnelClient) request(ctx context.Context, r tunnelRequest) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", b.path)
	if err != nil {
		return nil, core.ErrEngine
	}
	cancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(42 * time.Second))
	_, err = io.WriteString(conn, b.secret)
	if err == nil {
		err = json.NewEncoder(conn).Encode(r)
	}
	var status [1]byte
	if err == nil {
		_, err = io.ReadFull(conn, status[:])
	}
	if cancel() && err == nil && status[0] == ready && ctx.Err() == nil {
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	}
	_ = conn.Close()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, statusError(status[0])
}
func statusError(code byte) error {
	switch code {
	case conflict:
		return errConflict
	case noRoute:
		return errRoute
	case noUplink:
		return errUplink
	case uplinkLost:
		return errUplinkLost
	case noDNS:
		return errDNS
	case dnsSetupFailed:
		return errDNSSetup
	case dnsPriorityLost:
		return errDNSPriority
	case dnsReadFailed:
		return errDNSRead
	case denied:
		return core.ErrAuth
	case invalid:
		return core.ErrConfig
	case unavailable:
		return core.ErrEngine
	case linkFailed:
		return core.ErrBinding
	default:
		return core.ErrOpen
	}
}

type delegated struct {
	openvpn.Driver
	client  tunnelClient
	outside core.Dialer
}

func (d delegated) Open(ctx context.Context, t core.Target) (core.Session, error) {
	raw, err := d.Lookup(t)
	if err != nil {
		return nil, core.ErrConfig
	}
	user, pass, err := d.Credentials(ctx, t)
	if err != nil {
		return nil, core.ErrAuth
	}
	release := func() {}
	if d.outside != nil {
		raw, release, err = openvpn.BindRemotes(raw, d.outside)
		if err != nil {
			return nil, err
		}
	}
	id := rand.Text()
	conn, err := d.client.request(ctx, tunnelRequest{ID: id, Open: &raw, User: user, Password: pass, Mode: d.IPMode, Report: true})
	if err != nil {
		release()
		return nil, err
	}
	var report openvpn.Push
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if json.NewDecoder(io.LimitReader(conn, 128<<10)).Decode(&report) != nil {
		release()
		_ = conn.Close()
		return nil, core.ErrBinding
	}
	_ = conn.SetReadDeadline(time.Time{})
	if dst, ok := ctx.Value(pushKey{}).(*openvpn.Push); ok && dst != nil {
		*dst = report
	}
	s := &lease{id: id, control: conn, done: make(chan struct{}), client: d.client}
	go func() { var one [1]byte; _, _ = conn.Read(one[:]); release(); close(s.done) }()
	return s, nil
}

type lease struct {
	id      string
	control net.Conn
	client  tunnelClient
	done    chan struct{}
}

func (s *lease) Close() error          { _ = s.control.Close(); return nil }
func (s *lease) Done() <-chan struct{} { return s.done }
func (s *lease) DialContext(ctx context.Context, network, dest string) (net.Conn, error) {
	if network != "tcp" && network != "udp" {
		return nil, core.ErrNetwork
	}
	c, err := s.client.request(ctx, tunnelRequest{ID: s.id, Destination: dest, UDP: network == "udp"})
	if err == nil && network == "udp" {
		return packet.Framed{Conn: c}, nil
	}
	return c, err
}
