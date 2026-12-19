package packet

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"hvpn/core"
)

type echoRouter struct{ calls chan string }

func (r echoRouter) Route(name string) (core.Route, error) {
	action := core.Direct
	if name == "vpn.test" {
		action = core.Via
	}
	if name == "block.test" {
		action = core.Block
	}
	return core.Route{Action: action}, nil
}
func (r echoRouter) DialContext(_ context.Context, network, dest string) (net.Conn, error) {
	r.calls <- network + " " + dest
	a, b := net.Pipe()
	go func() { defer b.Close(); _, _ = io.Copy(b, b) }()
	return a, nil
}
func query(_ context.Context, _ string, raw []byte) ([]byte, error) {
	var q dnsmessage.Message
	if err := q.Unpack(raw); err != nil {
		return nil, err
	}
	q.Response = true
	q.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 18}}}}
	return q.Pack()
}
func question(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 37}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, Type: typ}}}
	b, e := q.Pack()
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestDNSRules(t *testing.T) {
	s := Stack{ctx: t.Context(), Config: Config{Router: echoRouter{}, Query: query, Mode: "ipv4"}}
	for _, tt := range []struct {
		name    string
		typ     dnsmessage.Type
		code    dnsmessage.RCode
		answers int
	}{
		{"direct.test", 1, 0, 1}, {"vpn.test", 1, 0, 1}, {"block.test", 1, 3, 0}, {"vpn.test", 28, 0, 0}, {"vpn.test", 65, 0, 0},
	} {
		var m dnsmessage.Message
		if e := m.Unpack(s.answer("udp", question(t, tt.name, tt.typ))); e != nil || m.RCode != tt.code || len(m.Answers) != tt.answers || m.ID != 37 {
			t.Fatalf("%s DNS response %v %v", tt.name, m, e)
		}
		if len(m.Answers) > 0 {
			ip := netip.AddrFrom4(m.Answers[0].Body.(*dnsmessage.AResource).A)
			name, virtual := s.names.lookup(ip)
			if tt.name == "vpn.test" && (!virtual || name != tt.name) || tt.name == "direct.test" && (virtual || ip.String() != "192.0.2.18") {
				t.Fatal("bad DNS mapping")
			}
		}
	}
	if _, virtual := s.names.lookup(netip.MustParseAddr("198.18.25.30")); !virtual {
		t.Fatal("stale alias would go direct")
	}
}

// A second isolated TCP/IP stack acts as macOS. A memory pipe carries actual
// utun-framed IPv4/IPv6 packets in both directions. No OS routes or sockets.
func TestPacketPath(t *testing.T) {
	a, b := net.Pipe()
	router := echoRouter{make(chan string, 10)}
	server, e := Start(a, Config{Router: router, Query: query})
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	nic := channel.New(512, MTU, "")
	osStack := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	if err := osStack.CreateNIC(1, nic); err != nil {
		t.Fatal(err)
	}
	defer osStack.Close()
	for _, src := range []string{"198.18.0.1", "fd48:7670:6e00::1"} {
		ip := netip.MustParseAddr(src)
		proto := ipv4.ProtocolNumber
		if ip.Is6() {
			proto = ipv6.ProtocolNumber
		}
		if err := osStack.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix()}, stack.AddressProperties{}); err != nil {
			t.Fatal(err)
		}
	}
	osStack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	client := &Stack{ctx: ctx, cancel: cancel, stack: osStack, link: nic, dev: b, stopped: make(chan struct{})}
	go client.run()
	defer client.Close()
	connect := func(proto string, ip netip.Addr, port uint16) net.Conn {
		t.Helper()
		addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ip.AsSlice()), Port: port}
		family := ipv4.ProtocolNumber
		if ip.Is6() {
			family = ipv6.ProtocolNumber
		}
		var c net.Conn
		var err error
		if proto == "tcp" {
			c, err = gonet.DialContextTCP(ctx, osStack, addr, family)
		} else {
			c, err = gonet.DialUDP(osStack, nil, &addr, family)
		}
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		return c
	}
	for _, proto := range []string{"tcp", "udp"} {
		var dns net.Conn = connect(proto, netip.MustParseAddr(DNS), 53)
		if proto == "tcp" {
			dns = Framed{dns}
		}
		for _, typ := range []dnsmessage.Type{1, 28} {
			_, err := dns.Write(question(t, "vpn.test", typ))
			if err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 1500)
			n, e := dns.Read(b)
			if e != nil {
				t.Fatal(proto, typ, e)
			}
			var m dnsmessage.Message
			if m.Unpack(b[:n]) != nil || len(m.Answers) != 1 {
				t.Fatal("bad alias")
			}
			var ip netip.Addr
			if typ == 1 {
				ip = netip.AddrFrom4(m.Answers[0].Body.(*dnsmessage.AResource).A)
			} else {
				ip = netip.AddrFrom16(m.Answers[0].Body.(*dnsmessage.AAAAResource).AAAA)
			}
			c := connect(proto, ip, 8443)
			body := []byte("echo")
			if _, err = c.Write(body); err != nil {
				t.Fatal(err)
			}
			n, e = c.Read(b)
			if e != nil || !bytes.Equal(body, b[:n]) {
				t.Fatal("traffic", proto, ip, n, e)
			}
			if got := <-router.calls; got != proto+" vpn.test:8443" {
				t.Fatal(got)
			}
			_ = c.Close()
		}
		_ = dns.Close()
	}
}
func TestSniff(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() { _ = tls.Client(b, &tls.Config{ServerName: "vpn.test"}).HandshakeContext(t.Context()) }()
	if raw, name := sniff(a, 443); len(raw) < 10 || name != "vpn.test" {
		t.Fatal("did not preserve TLS handshake", name)
	}
}
