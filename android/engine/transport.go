package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	xcore "github.com/xtls/xray-core/core"
	"hvpn/core"
	"hvpn/drivers/custom"
	"hvpn/drivers/proxy"
)

type driver struct {
	mode   string
	login  *login
	nodes  map[string]descriptor
	direct core.Dialer
	// Fixed by the app, never supplied by a subscription.
	check     string
	tlsConfig *tls.Config
}

type timed struct {
	core.Session
	latency time.Duration
}

func (s *timed) OpeningLatency() time.Duration { return s.latency }

func (d *driver) Probe(ctx context.Context, t core.Target) (time.Duration, error) {
	if d.nodes[t.Node.ID].Family == "cstp" || d.nodes[t.Node.ID].home != nil || d.nodes[t.Node.ID].vpn != nil {
		return 0, core.ErrUnmeasured
	}
	session, err := d.Open(ctx, t)
	if err != nil {
		return 0, err
	}
	defer session.Close()
	return session.(*timed).latency, nil
}

func (d *driver) Open(ctx context.Context, t core.Target) (core.Session, error) {
	item, ok := d.nodes[t.Node.ID]
	if !ok {
		return nil, core.ErrConfig
	}
	if item.vpn != nil {
		return d.openVPN(ctx, t, item.vpn)
	}
	start := time.Now()
	if item.home != nil {
		profile := *item.home
		node, err := profile.Node()
		if err != nil {
			return nil, err
		}
		t.Node = node
		wg := custom.Driver{Profiles: map[string]custom.Profile{t.ProfileID: profile}, Direct: d.direct, IPMode: d.mode}
		s, e := wg.Open(ctx, t)
		if e != nil {
			return nil, e
		}
		if profile.Kind != custom.Home {
			return s, nil
		}
		return &timed{s, time.Since(start)}, nil
	}
	if remote, ok := proxy.Decode(item.outbound); ok {
		if len(item.extra) > 0 {
			return nil, core.ErrConfig
		}
		if remote.Protocol == "cstp" {
			once, ok := ctx.Value(gatewayLogin{}).(*atomic.Pointer[login])
			if !ok {
				return nil, core.ErrAuth
			}
			input := once.Swap(nil)
			if input == nil {
				return nil, core.ErrAuth
			}
			return proxy.OpenCSTP(ctx, remote, d.direct, nil, input.User, input.Password)
		}
		s, err := proxy.NewRemote(remote, d.direct, nil)
		if err != nil {
			return nil, err
		}
		elapsed, err := d.verify(ctx, s)
		if err != nil {
			s.Close()
			return nil, err
		}
		return &timed{s, elapsed}, nil
	}
	base := context.Background()
	forceIP := d.mode == "ipv4" || d.mode == "ipv6"
	if forceIP || item.Protocol == "Hysteria2" {
		var main object
		if json.Unmarshal(item.outbound, &main) != nil {
			return nil, core.ErrConfig
		}
		if item.Protocol == "Hysteria2" {
			settings := obj(main, "settings")
			ep := hyEndpoint{alias: item.ID + hySuffix, host: text(settings, "address")}
			if ep.host == "" {
				return nil, core.ErrConfig
			}
			settings["address"] = ep.alias
			base = context.WithValue(base, hyEndpointKey{}, ep)
		}
		if forceIP {
			main["targetStrategy"] = "ForceIPv" + d.mode[3:]
		}
		item.outbound, _ = json.Marshal(main)
	}
	raw, _ := json.Marshal(object{"log": object{"loglevel": "none"}, "outbounds": item.outbounds()})
	instance, err := xcore.StartInstance("json", raw)
	if err != nil {
		return nil, core.ErrConfig
	}
	life, cancel := context.WithCancel(base)
	s := &session{Instance: instance, life: life, cancel: cancel}
	elapsed, err := d.verify(ctx, s)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	// The engine monitors only published sessions, never temporary probes.
	return &timed{s, elapsed}, nil
}

func (d *driver) verify(ctx context.Context, s core.Dialer) (time.Duration, error) {
	start := time.Now()
	conn, err := s.DialContext(ctx, "tcp", d.check)
	if err != nil {
		return 0, core.ErrOpen
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err = tls.Client(conn, d.tlsConfig).HandshakeContext(ctx); err != nil {
		return 0, core.ErrTLS
	}
	return time.Since(start), nil
}

// One proxy per instance, optionally with its validated fragment transport.
type session struct {
	*xcore.Instance
	life   context.Context
	cancel context.CancelFunc
}

func (s *session) Done() <-chan struct{} { return s.life.Done() }
func (s *session) Close() error {
	s.cancel()
	return s.Instance.Close()
}
func (s *session) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	proto := "tcp"
	if strings.HasPrefix(network, "udp") {
		proto = "udp"
	}
	dest, err := xnet.ParseDestination(proto + ":" + address)
	if err != nil {
		return nil, core.ErrDestination
	}
	// The core cancels dial contexts immediately after setup. Dispatch itself
	// continues until the flow is closed by the core or the packet stack.
	lifetime, cancel := context.WithCancel(s.life)
	stop := context.AfterFunc(ctx, cancel)
	c, err := xcore.Dial(lifetime, s.Instance, dest)
	stop()
	if err != nil || ctx.Err() != nil {
		cancel()
		if c != nil {
			c.Close()
		}
		return nil, core.ErrOpen
	}
	return &flow{Conn: c, cancel: cancel}, nil
}

type flow struct {
	net.Conn
	once   sync.Once
	cancel context.CancelFunc
	mu     sync.Mutex
	timer  *time.Timer
	closed bool
}

func (c *flow) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		if c.timer != nil {
			c.timer.Stop()
		}
		c.mu.Unlock()
		c.cancel()
		c.Conn.Close()
	})
	return nil
}

// Xray's public Dial stream lacks a separate write half-close. Let the
// response drain after local EOF instead of aborting both directions.
// Bound this grace period for peers that wait for a FIN indefinitely.
func (c *flow) CloseWrite() error {
	return c.SetDeadline(time.Now().Add(30 * time.Second))
}

// Xray's pipe has no deadlines. Enforce the packet pump's UDP idle timeout.
func (c *flow) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if c.timer != nil {
		c.timer.Stop()
	}
	if !t.IsZero() {
		c.timer = time.AfterFunc(time.Until(t), func() { c.Close() })
	}
	return nil
}
