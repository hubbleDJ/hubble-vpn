// Package packet adapts IP packets to the same per-flow routing core used by
// other clients. It has no permissions to change the host routing table.
package packet

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"hvpn/core"
)

const MTU = 1400
const DNS = "198.18.0.2"

type Router interface {
	core.Dialer
	Route(string) (core.Route, error)
}
type Config struct {
	Router Router
	Mode   string
	Query  func(context.Context, string, []byte) ([]byte, error)
}

type Stack struct {
	Config
	link    *channel.Endpoint
	stack   *stack.Stack
	dev     io.ReadWriteCloser
	ctx     context.Context
	cancel  context.CancelFunc
	stopped chan struct{}
	names   table
	slots   chan struct{}
}

func Start(dev io.ReadWriteCloser, cfg Config) (*Stack, error) {
	if dev == nil || cfg.Router == nil || cfg.Query == nil {
		return nil, core.ErrConfig
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Stack{Config: cfg, dev: dev, link: channel.New(1024, MTU, ""), ctx: ctx, cancel: cancel, stopped: make(chan struct{}), slots: make(chan struct{}, 4096)}
	n := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		HandleLocal:        false,
	})
	s.stack = n
	if n.CreateNIC(1, s.link) != nil || n.SetPromiscuousMode(1, true) != nil || n.SetSpoofing(1, true) != nil {
		cancel()
		n.Close()
		s.link.Close()
		return nil, core.ErrBinding
	}
	n.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	n.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(n, 0, 1024, s.acceptTCP).HandlePacket)
	n.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(n, s.acceptUDP).HandlePacket)
	go s.run()
	return s, nil
}

func (s *Stack) Done() <-chan struct{} { return s.stopped }
func (s *Stack) Close()                { s.cancel(); <-s.stopped }
func (s *Stack) run() {
	var ioWG sync.WaitGroup
	ioWG.Add(2)
	go func() { defer ioWG.Done(); defer s.cancel(); s.input() }()
	go func() { defer ioWG.Done(); defer s.cancel(); s.output() }()
	<-s.ctx.Done()
	_ = s.dev.Close()
	ioWG.Wait()
	s.stack.Close()
	s.link.Close()
	s.stack.Wait()
	close(s.stopped)
}

// Darwin utun prepends a 32-bit network-order AF_INET or AF_INET6.
func (s *Stack) input() {
	for {
		b := make([]byte, MTU+4)
		size, err := s.dev.Read(b)
		if err != nil {
			return
		}
		if size < 5 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch binary.BigEndian.Uint32(b) {
		case 2:
			proto = ipv4.ProtocolNumber
			if b[4]>>4 != 4 {
				continue
			}
		case 30:
			proto = ipv6.ProtocolNumber
			if b[4]>>4 != 6 {
				continue
			}
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b[4:size])})
		s.link.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
}
func (s *Stack) output() {
	b := make([]byte, 4, MTU+4)
	for {
		p := s.link.ReadContext(s.ctx)
		if p == nil {
			return
		}
		family := uint32(2)
		if p.NetworkProtocolNumber == ipv6.ProtocolNumber {
			family = 30
		}
		binary.BigEndian.PutUint32(b, family)
		b = b[:4]
		for _, v := range p.AsSlices() {
			b = append(b, v...)
		}
		p.DecRef()
		if n, err := s.dev.Write(b); err != nil || n != len(b) {
			return
		}
	}
}
func (s *Stack) acceptTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	var q waiter.Queue
	ep, err := r.CreateEndpoint(&q)
	r.Complete(err != nil)
	if err == nil {
		s.accept(gonet.NewTCPConn(&q, ep), id, "tcp")
	}
}
func (s *Stack) acceptUDP(r *udp.ForwarderRequest) {
	var q waiter.Queue
	ep, err := r.CreateEndpoint(&q)
	if err == nil {
		s.accept(gonet.NewUDPConn(&q, ep), r.ID(), "udp")
	}
}
func (s *Stack) accept(c net.Conn, id stack.TransportEndpointID, network string) {
	ip, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok || !ip.IsGlobalUnicast() || ip.IsLoopback() || id.LocalPort == 0 {
		_ = c.Close()
		return
	}
	select {
	case s.slots <- struct{}{}:
		go func() {
			defer func() { <-s.slots }()
			defer c.Close()
			stop := context.AfterFunc(s.ctx, func() { _ = c.Close() })
			defer stop()
			s.forward(c, network, netip.AddrPortFrom(ip.Unmap(), id.LocalPort))
		}()
	default:
		_ = c.Close()
	}
}

func (s *Stack) forward(c net.Conn, network string, dest netip.AddrPort) {
	if dest.Port() == 53 && dest.Addr().String() == DNS {
		s.resolve(c, network)
		return
	}
	name, synthetic := s.names.lookup(dest.Addr())
	if synthetic && name == "" {
		return
	}
	target := dest.String()
	var preface []byte
	if name != "" {
		target = net.JoinHostPort(name, portString(dest.Port()))
	} else if network == "tcp" && (dest.Port() == 443 || dest.Port() == 80) {
		// Existing DNS caches may still contain real IP addresses at startup.
		// Read only a bounded handshake, never terminate TLS or log its contents.
		preface, name = sniff(c, dest.Port())
	}
	ctx, cancel := context.WithTimeout(s.ctx, 25*time.Second)
	var remote net.Conn
	var err error
	if !synthetic && name != "" {
		if d, ok := s.Router.(interface {
			DialWithName(context.Context, string, string, string) (net.Conn, error)
		}); ok {
			remote, err = d.DialWithName(ctx, network, target, name)
		} else {
			err = core.ErrDestination
		}
	} else {
		remote, err = s.Router.DialContext(ctx, network, target)
	}
	cancel()
	if err != nil {
		return
	}
	defer remote.Close()
	stop := context.AfterFunc(s.ctx, func() { _ = remote.Close() })
	defer stop()
	if len(preface) > 0 {
		if _, err = remote.Write(preface); err != nil {
			return
		}
	}
	if network == "udp" {
		Datagrams(c, remote, 90*time.Second)
		return
	}
	Streams(c, remote)
}

func Streams(a, b net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := io.Copy(b, a)
		if w, ok := b.(interface{ CloseWrite() error }); ok && err == nil && w.CloseWrite() == nil {
			return
		}
		_ = b.Close()
	}()
	_, _ = io.Copy(a, b)
	_ = a.Close()
	_ = b.Close()
	<-done
}

// Copy one datagram per write. io.Copy may merge, split or truncate UDP packets.
func Datagrams(a, b net.Conn, ttl time.Duration) {
	pump := func(dst, src net.Conn) {
		defer a.Close()
		defer b.Close()
		buf := make([]byte, 65535)
		for {
			until := time.Now().Add(ttl)
			_ = src.SetDeadline(until)
			_ = dst.SetDeadline(until)
			n, e := src.Read(buf)
			if e != nil {
				return
			}
			if m, e := dst.Write(buf[:n]); e != nil || m != n {
				return
			}
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); pump(b, a) }()
	pump(a, b)
	<-done
}

// Framed carries UDP over a private Unix stream, preserving datagram boundaries.
type Framed struct{ net.Conn }

func (f Framed) Read(p []byte) (int, error) {
	var header [2]byte
	if _, e := io.ReadFull(f.Conn, header[:]); e != nil {
		return 0, e
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n > len(p) {
		return 0, io.ErrShortBuffer
	}
	return io.ReadFull(f.Conn, p[:n])
}
func (f Framed) Write(p []byte) (int, error) {
	if len(p) > 65535 {
		return 0, errors.New("oversize datagram")
	}
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(p)))
	if _, e := f.Conn.Write(header[:]); e != nil {
		return 0, e
	}
	return f.Conn.Write(p)
}
