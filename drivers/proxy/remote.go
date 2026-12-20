package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"hvpn/core"
)

// Remote is private connection material. It is never returned on the status API.
type Remote struct {
	Protocol string   `json:"protocol"`
	Tag      string   `json:"tag,omitempty"`
	Settings Endpoint `json:"settings"`
}
type Endpoint struct {
	Up       int      `json:"upMbps,omitempty"`
	Down     int      `json:"downMbps,omitempty"`
	Address  string   `json:"address"`
	Port     int      `json:"port"`
	User     string   `json:"user,omitempty"`
	Password string   `json:"password,omitempty"`
	SNI      string   `json:"sni,omitempty"`
	ALPN     []string `json:"alpn,omitempty"`
}

func (r Remote) String() string     { return "remote proxy" }
func (r Remote) GoString() string   { return r.String() }
func (e Endpoint) endpoint() string { return net.JoinHostPort(e.Address, strconv.Itoa(e.Port)) }
func (e Endpoint) uuid() []byte {
	id, err := hex.DecodeString(strings.ReplaceAll(e.User, "-", ""))
	if err != nil || len(id) != 16 {
		return nil
	}
	return id
}
func public(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.ContainsAny(h, "\x00\t\r\n /\\%?#@[]") {
		return false
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		ip = ip.Unmap()
		return ip.IsGlobalUnicast() && !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
	}
	return len(h) <= 253 && strings.Contains(h, ".") && !strings.Contains(h, ":")
}
func Decode(raw []byte) (Remote, bool) {
	var r Remote
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if !json.Valid(raw) || dec.Decode(&r) != nil || !r.valid() {
		return Remote{}, false
	}
	return r, true
}
func (r Remote) valid() bool {
	v, ok := core.CapabilityFor(r.Protocol)
	e := r.Settings
	if !ok || v.Driver != "remote" || !public(e.Address) || e.Port < 1 || e.Port > 65535 || len(e.Password) > 4096 || strings.ContainsAny(e.SNI, " /\r\n\t\\@?#") || len(e.SNI) > 253 || len(e.ALPN) > 8 {
		return false
	}
	for _, a := range e.ALPN {
		if a == "" || len(a) > 255 || strings.ContainsAny(a, "\r\n\x00") {
			return false
		}
	}
	if r.Protocol != "hy1" && (e.Up != 0 || e.Down != 0) {
		return false
	}
	switch r.Protocol {
	case "naive", "trusttunnel":
		return len(e.ALPN) == 0 && e.User != "" && len(e.User) <= 255 && e.Password != "" && !strings.Contains(e.User, ":")
	case "cstp":
		return e.User == "" && e.Password == "" && e.SNI == "" && len(e.ALPN) == 0 && !strings.ContainsAny(e.Address, "<>&\"'")
	case "hy1":
		return e.User == "" && e.Up > 0 && e.Up <= 100000 && e.Down > 0 && e.Down <= 100000
	case "tuic4":
		return e.User == "" && e.Password != ""
	case "tuic5":
		return e.uuid() != nil && e.Password != ""
	case "anytls":
		return e.User == "" && e.Password != ""
	case "socks5", "http", "https":
		return len(e.ALPN) == 0 && (e.SNI == "" || r.Protocol == "https") && len(e.User) <= 255 && len(e.Password) <= 255 && (e.User == "") == (e.Password == "") && !strings.Contains(e.User, ":")
	}
	return false
}

// ParseRemote handles explicit inputs only. A plain HTTPS URL in the
// subscription field is handled by the subscription fetcher instead.
func ParseRemote(line string) (Remote, error) {
	var r Remote
	u, err := url.Parse(line)
	if err != nil || u.Opaque != "" || u.Path != "" && u.Path != "/" {
		return r, core.ErrConfig
	}
	r.Protocol = u.Scheme
	if r.Protocol == "anyconnect" {
		r.Protocol = "cstp"
	}
	if r.Protocol == "cstp" && (u.User != nil || u.RawQuery != "" || u.Fragment != "") {
		return Remote{}, core.ErrConfig
	}
	if r.Protocol == "naive+https" {
		r.Protocol = "naive"
	}
	if r.Protocol == "tuic" {
		r.Protocol = "tuic5"
		if u.Query().Get("version") == "4" {
			r.Protocol = "tuic4"
		}
	}
	if r.Protocol == "hysteria" {
		r.Protocol = "hy1"
	}
	if r.Protocol == "socks" {
		r.Protocol = "socks5"
	}
	e := &r.Settings
	e.Address = u.Hostname()
	e.Port, _ = strconv.Atoi(u.Port())
	if r.Protocol == "cstp" && u.Port() == "" {
		e.Port = 443
	}
	if u.User != nil {
		e.User = u.User.Username()
		e.Password, _ = u.User.Password()
		if r.Protocol == "tuic4" || r.Protocol == "hy1" {
			if _, pair := u.User.Password(); pair {
				return Remote{}, core.ErrConfig
			}
			e.Password, e.User = e.User, ""
		}
		if r.Protocol == "anytls" && e.Password == "" {
			e.Password = e.User
			e.User = ""
		}
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return Remote{}, core.ErrConfig
	}
	for k, values := range q {
		if len(values) != 1 {
			return Remote{}, core.ErrConfig
		}
		switch k {
		case "auth", "upmbps", "downmbps", "peer", "protocol":
			if r.Protocol != "hy1" {
				return Remote{}, core.ErrConfig
			}
			switch k {
			case "auth":
				if e.Password != "" {
					return Remote{}, core.ErrConfig
				}
				e.Password = q.Get(k)
			case "peer":
				if q.Has("sni") {
					return Remote{}, core.ErrConfig
				}
				e.SNI = q.Get(k)
			case "upmbps":
				e.Up, _ = strconv.Atoi(q.Get(k))
			case "downmbps":
				e.Down, _ = strconv.Atoi(q.Get(k))
			case "protocol":
				if q.Get(k) != "udp" {
					return Remote{}, core.ErrConfig
				}
			}
		case "sni":
			e.SNI = q.Get(k)
		case "alpn":
			e.ALPN = strings.Split(q.Get(k), ",")
		case "version":
			if r.Protocol != "tuic"+q.Get(k) || (r.Protocol != "tuic4" && r.Protocol != "tuic5") {
				return Remote{}, core.ErrProtocol
			}
		case "insecure", "allow_insecure", "allowInsecure":
			if q.Get(k) != "0" && q.Get(k) != "false" {
				return Remote{}, core.ErrTLS
			}
		default:
			return Remote{}, core.ErrConfig
		}
	}
	if !r.valid() {
		return Remote{}, core.ErrConfig
	}
	return r, nil
}

type RemoteSession struct {
	remote Remote
	uplink core.Dialer
	roots  *x509.CertPool
	life   context.Context
	stop   context.CancelFunc
	mu     sync.Mutex
	flows  map[*tracked]bool
}
type tracked struct {
	net.Conn
	s    *RemoteSession
	once sync.Once
}

func (f *tracked) Close() error {
	f.once.Do(func() { f.s.mu.Lock(); delete(f.s.flows, f); f.s.mu.Unlock(); _ = f.Conn.Close() })
	return nil
}
func NewRemote(r Remote, d core.Dialer, roots *x509.CertPool) (*RemoteSession, error) {
	if d == nil || !r.valid() || r.Protocol == "cstp" {
		return nil, core.ErrConfig
	}
	life, stop := context.WithCancel(context.Background())
	return &RemoteSession{remote: r, uplink: d, roots: roots, life: life, stop: stop, flows: map[*tracked]bool{}}, nil
}
func (s *RemoteSession) Done() <-chan struct{} { return s.life.Done() }
func (s *RemoteSession) Close() error {
	s.stop()
	s.mu.Lock()
	var list []*tracked
	for c := range s.flows {
		list = append(list, c)
	}
	s.mu.Unlock()
	for _, c := range list {
		c.Close()
	}
	return nil
}
func (s *RemoteSession) DialContext(parent context.Context, network, addr string) (net.Conn, error) {
	if _, _, err := split(addr); err != nil {
		return nil, err
	}
	if s.life.Err() != nil {
		return nil, core.ErrClosed
	}
	cap, _ := core.CapabilityFor(s.remote.Protocol)
	udp := slices.Contains([]string{"udp", "udp4", "udp6"}, network)
	if udp && !cap.UDP || !udp && !slices.Contains([]string{"tcp", "tcp4", "tcp6"}, network) {
		return nil, core.ErrNetwork
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(s.life, cancel)
	defer stop()
	conn, err := s.open(ctx, addr, udp)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.life.Err() != nil {
		conn.Close()
		return nil, core.ErrClosed
	}
	f := &tracked{Conn: conn, s: s}
	s.flows[f] = true
	return f, nil
}

// Resolve on the same physical network before opening a socket. Pin the
// selected numeric address to avoid a second, potentially different lookup.
type peerResolver interface {
	LookupPeer(context.Context, string) ([]string, error)
}

func (s *RemoteSession) dialPeer(ctx context.Context, network string, e Endpoint) (net.Conn, error) {
	if resolver, ok := s.uplink.(peerResolver); ok && net.ParseIP(e.Address) == nil {
		addrs, err := resolver.LookupPeer(ctx, e.Address)
		if err != nil {
			return nil, core.ErrBinding
		}
		for _, ip := range addrs {
			if net.ParseIP(ip) == nil || !public(ip) {
				continue
			}
			c, err := s.uplink.DialContext(ctx, network, net.JoinHostPort(ip, strconv.Itoa(e.Port)))
			if err == nil {
				return c, nil
			}
			if ctx.Err() != nil {
				break
			}
		}
		return nil, core.ErrBinding
	}
	return s.uplink.DialContext(ctx, network, e.endpoint())
}
func (s *RemoteSession) open(ctx context.Context, addr string, udp bool) (net.Conn, error) {
	r := s.remote
	e := r.Settings
	netw := "tcp"
	if r.Protocol == "tuic5" || r.Protocol == "tuic4" || r.Protocol == "hy1" {
		netw = "udp"
	}
	raw, err := s.dialPeer(ctx, netw, e)
	if err != nil {
		return nil, core.ErrOpen
	}
	host, _, err := net.SplitHostPort(raw.RemoteAddr().String())
	if err != nil || !public(host) || net.ParseIP(host) == nil {
		raw.Close()
		return nil, core.ErrBinding
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	if until, ok := ctx.Deadline(); ok {
		raw.SetDeadline(until)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: e.SNI, RootCAs: s.roots, NextProtos: e.ALPN}
	if cfg.ServerName == "" {
		cfg.ServerName = e.Address
	}
	c := raw
	h2 := r.Protocol == "naive" || r.Protocol == "trusttunnel"
	if h2 {
		cfg.NextProtos = []string{"h2"}
	}
	if h2 || r.Protocol == "https" || r.Protocol == "anytls" {
		t := tls.Client(raw, cfg)
		if t.HandshakeContext(ctx) != nil {
			raw.Close()
			return nil, core.ErrTLS
		}
		c = t
	}
	var out net.Conn
	switch r.Protocol {
	case "tuic5", "tuic4", "hy1":
		out, err = openQUIC(ctx, c, cfg, r, addr)
	case "anytls":
		out, err = openAnyTLS(c, e, addr)
	case "naive", "trusttunnel":
		out, err = openHTTP2(c.(*tls.Conn), r, addr)
	case "socks5":
		out, err = handshake(c, addr, e.User, e.Password, udp, func(req []byte) (net.Conn, error) { return remoteUDP(ctx, c, req, s.uplink) })
	case "http", "https":
		out, err = connectAuth(c, addr, e.User, e.Password)
	default:
		err = core.ErrProtocol
	}
	if err != nil || !stop() || ctx.Err() != nil {
		if out != nil {
			out.Close()
		}
		raw.Close()
		return nil, core.ErrOpen
	}
	raw.SetDeadline(time.Time{})
	return out, nil
}
