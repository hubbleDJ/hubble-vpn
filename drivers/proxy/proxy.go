// Package proxy connects the core to existing per-node loopback gateways.
// It does not configure, authenticate or start any external VPN engine.
package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"hvpn/core"
)

const (
	SOCKS5      = "socks5"
	HTTPConnect = "http-connect"
)

var errHandshake = errors.New("invalid or rejected proxy handshake")

// New returns a TCP driver for one protocol. check is an explicit host:port
// reached THROUGH each gateway for probes and opening a session. The dialer
// is used only for the numeric loopback address in Node.Address.
func New(protocol, check string, d core.Dialer) (core.Driver, error) {
	if d == nil {
		return nil, errors.New("missing gateway dialer")
	}
	if _, _, err := split(check); err != nil {
		return nil, err
	}
	var handshake func(net.Conn, string) (net.Conn, error)
	switch protocol {
	case SOCKS5:
		handshake = socks5
	case HTTPConnect:
		handshake = connect
	default:
		return nil, core.ErrProtocol
	}
	return &driver{dialer: d, check: check, handshake: handshake}, nil
}

type driver struct {
	dialer    core.Dialer
	check     string
	handshake func(net.Conn, string) (net.Conn, error)
	associate func(net.Conn, string) (net.Conn, error)
}

type session struct {
	*driver
	gateway string
}

// Gateway connectivity is checked end to end. A listening local port alone
// cannot establish whether the upstream path works.
func (d *driver) checkPath(ctx context.Context, t core.Target) (*session, error) {
	endpoint, err := netip.ParseAddrPort(t.Node.Address)
	if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 || endpoint.Addr().Zone() != "" {
		return nil, errors.New("expected a loopback gateway")
	}
	s := &session{d, endpoint.String()}
	conn, err := s.DialContext(ctx, "tcp", d.check)
	if err != nil {
		return nil, err
	}
	_ = conn.Close()
	return s, nil
}

func (d *driver) Probe(ctx context.Context, t core.Target) (time.Duration, error) {
	start := time.Now()
	_, err := d.checkPath(ctx, t)
	return time.Since(start), err
}

func (d *driver) Open(ctx context.Context, t core.Target) (core.Session, error) {
	s, err := d.checkPath(ctx, t)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// These gateways create one TCP connection per flow. Core owns those
// connections. There is no background process or persistent control socket.
func (*session) Done() <-chan struct{} { return nil }
func (*session) Close() error          { return nil }

func (s *session) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	handshake := s.handshake
	if network == "udp" && s.associate != nil {
		handshake = s.associate
	} else if network != "tcp" {
		return nil, core.ErrNetwork
	}
	if _, _, err := split(address); err != nil {
		return nil, err
	}
	conn, err := s.dialer.DialContext(ctx, "tcp", s.gateway)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	result, err := handshake(conn, address)
	if !stop() || ctx.Err() != nil {
		if result != nil {
			_ = result.Close()
		}
		_ = conn.Close()
		return nil, ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return result, nil
}

func split(address string) (string, uint16, error) {
	host, port, err := net.SplitHostPort(address)
	p, e := strconv.ParseUint(port, 10, 16)
	if err != nil || e != nil || p == 0 || len(host) == 0 || len(host) > 255 || strings.ContainsAny(host, " \r\n\t%/@?#") {
		return "", 0, core.ErrDestination
	}
	return host, uint16(p), nil
}

func socks5(c net.Conn, address string) (net.Conn, error) {
	return negotiate(c, address, "", "")
}

// AuthenticatedSOCKS returns a TCP dialer pinned to a single loopback gateway.
// Authentication is mandatory; a no-auth reply is not accepted.
func AuthenticatedSOCKS(gateway, user, password string) (core.Dialer, error) {
	ep, err := netip.ParseAddrPort(gateway)
	if err != nil || !ep.Addr().IsLoopback() || ep.Port() == 0 || ep.Addr().Zone() != "" ||
		len(user) == 0 || len(user) > 255 || len(password) == 0 || len(password) > 255 {
		return nil, core.ErrConfig
	}
	d := &driver{dialer: &net.Dialer{}, handshake: func(c net.Conn, dest string) (net.Conn, error) {
		return negotiate(c, dest, user, password)
	}, associate: func(c net.Conn, dest string) (net.Conn, error) {
		return negotiateCommand(c, dest, user, password, true)
	}}
	return &session{d, ep.String()}, nil
}

func negotiate(c net.Conn, address, user, password string) (net.Conn, error) {
	return negotiateCommand(c, address, user, password, false)
}
func negotiateCommand(c net.Conn, address, user, password string, udp bool) (net.Conn, error) {
	return handshake(c, address, user, password, udp, nil)
}
func handshake(c net.Conn, address, user, password string, udp bool, associate func([]byte) (net.Conn, error)) (net.Conn, error) {
	host, port, err := split(address)
	if err != nil {
		return nil, err
	}
	var method byte
	if user != "" {
		method = 2
	}
	if _, err = c.Write([]byte{5, 1, method}); err != nil {
		return nil, err
	}
	var reply [4]byte
	if _, err = io.ReadFull(c, reply[:2]); err != nil {
		return nil, err
	}
	if reply[0] != 5 || reply[1] != method {
		return nil, errHandshake
	}
	if method == 2 {
		msg := append([]byte{1, byte(len(user))}, user...)
		msg = append(msg, byte(len(password)))
		msg = append(msg, password...)
		if _, err = c.Write(msg); err != nil {
			return nil, err
		}
		if _, err = io.ReadFull(c, reply[:2]); err != nil {
			return nil, err
		}
		if reply[0] != 1 || reply[1] != 0 {
			return nil, errHandshake
		}
	}
	req := []byte{5, 1, 0}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			req = append(req, 1)
		} else {
			req = append(req, 4)
		}
		req = append(req, ip.AsSlice()...)
	} else {
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, port)
	if udp {
		if associate != nil {
			return associate(req)
		}
		return associateUDP(c, req)
	}
	if _, err = c.Write(req); err != nil {
		return nil, err
	}
	if _, err = io.ReadFull(c, reply[:]); err != nil {
		return nil, err
	}
	if reply[0] != 5 || reply[1] != 0 || reply[2] != 0 {
		return nil, errHandshake
	}
	size := 0
	switch reply[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		if _, err = io.ReadFull(c, reply[:1]); err != nil {
			return nil, err
		}
		size = int(reply[0])
	default:
		return nil, errHandshake
	}
	if _, err = io.CopyN(io.Discard, c, int64(size+2)); err != nil {
		return nil, err
	}
	return c, nil
}

type buffered struct {
	net.Conn
	r *bufio.Reader
}

func (c *buffered) Read(p []byte) (int, error) { return c.r.Read(p) }

func connect(c net.Conn, address string) (net.Conn, error) {
	return connectAuth(c, address, "", "")
}
func connectAuth(c net.Conn, address, user, password string) (net.Conn, error) {
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: address}, Host: address}
	if user != "" {
		req.Header = http.Header{}
		req.SetBasicAuth(user, password)
		req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
		req.Header.Del("Authorization")
	}
	if err := req.Write(c); err != nil {
		return nil, err
	}
	// Bound response headers and preserve tunneled bytes already in the buffer.
	limited := &io.LimitedReader{R: c, N: 32 << 10}
	r := bufio.NewReader(limited)
	response, err := http.ReadResponse(r, req)
	if err != nil {
		return nil, errHandshake
	}
	if response.StatusCode/100 != 2 {
		return nil, fmt.Errorf("%w: HTTP %d", errHandshake, response.StatusCode)
	}
	limited.N = 1<<63 - 1
	return &buffered{c, r}, nil
}
