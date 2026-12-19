// Disposable local peer for an isolated emulator. Never uses a host TUN or
// enables forwarding. The generated single-use file is private and expires on exit.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"hvpn/drivers/custom"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
)

func check(e error) {
	if e != nil {
		panic("local peer setup failed")
	}
}
func peer() custom.Profile {
	p := custom.Profile{Kind: custom.Home, Seed: make([]byte, 32)}
	rand.Read(p.Seed)
	return p
}
func respond(t net.Listener, u net.PacketConn, value string) {
	go func() {
		for {
			c, err := t.Accept()
			if err != nil {
				return
			}
			c.Write([]byte(value + "\n"))
			c.Close()
		}
	}()
	go func() {
		b := make([]byte, 24)
		for {
			_, a, e := u.ReadFrom(b)
			if e != nil {
				return
			}
			u.WriteTo([]byte(value+"\n"), a)
		}
	}()
}
func main() {
	router, client := peer(), peer()
	server := netip.MustParseAddr("10.77.0.1")
	alias := netip.MustParseAddr("10.0.2.2")
	tun, n, e := netstack.CreateNetTUN([]netip.Addr{server, alias}, nil, 1280)
	check(e)
	if fd := os.Getenv("TUNTAP_SOCKET_FD"); fd != "" {
		services(n, server, alias)
		openvpn(tun, fd)
		return
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	pub, _ := base64.StdEncoding.DecodeString(client.PublicKey())
	check(dev.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=10.77.0.2/32\n", router.Seed, pub)))
	check(dev.Up())
	var state bytes.Buffer
	check(dev.IpcGetOperation(&state))
	port := ""
	for _, s := range strings.Split(state.String(), "\n") {
		if v, ok := strings.CutPrefix(s, "listen_port="); ok {
			port = v
		}
	}
	if port == "" {
		panic("no peer port")
	}
	services(n, server, alias)
	local, e := net.Listen("tcp", "127.0.0.1:18765")
	check(e)
	packets, e := net.ListenPacket("udp", "127.0.0.1:18765")
	check(e)
	respond(local, packets, "direct")
	out, e := os.OpenFile(os.Args[1], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	check(e)
	defer os.Remove(os.Args[1])
	_, e = fmt.Fprintf(out, "[Interface]\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = 10.0.2.2:%s\nAllowedIPs = 0.0.0.0/0\n", base64.StdEncoding.EncodeToString(client.Seed), router.PublicKey(), port)
	check(e)
	check(out.Close())
	fmt.Println("peer ready")
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	<-c
}

func services(n *netstack.Net, server, alias netip.Addr) {
	for _, addr := range []netip.Addr{server, alias} {
		ep := netip.AddrPortFrom(addr, 18765)
		t, e := n.ListenTCPAddrPort(ep)
		check(e)
		u, e := n.ListenUDPAddrPort(ep)
		check(e)
		respond(t, u, "tunnel")
	}
	dns, e := n.ListenUDPAddrPort(netip.AddrPortFrom(server, 53))
	check(e)
	go func() {
		b := make([]byte, 4096)
		for {
			size, from, err := dns.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(b[:size]) != nil || len(m.Questions) != 1 {
				continue
			}
			m.Response = true
			m.RecursionAvailable = true
			q := m.Questions[0]
			if q.Name.String() == "peer.test." && q.Type == dnsmessage.TypeA {
				m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 1}, Body: &dnsmessage.AResource{A: server.As4()}}}
			}
			data, _ := m.Pack()
			dns.WriteTo(data, from)
		}
	}()
}

// OpenVPN 2.7 --dev tun --dev-node unix:/absolute/path/to/peer uses a
// datagram socket instead of a host interface. No IP forwarding or root.
func openvpn(dev tun.Device, raw string) {
	fd, err := strconv.Atoi(raw)
	check(err)
	if fd < 3 {
		panic("invalid fixture fd")
	}
	socket := os.NewFile(uintptr(fd), "peer")
	defer socket.Close()
	defer dev.Close()
	go func() {
		b := [][]byte{make([]byte, 65535)}
		size := []int{0}
		for {
			if n, err := dev.Read(b, size, 0); err != nil || n != 1 {
				return
			}
			if _, err := socket.Write(b[0][:size[0]]); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, err := socket.Read(buf)
		if err != nil || n == 0 {
			return
		}
		if _, err = dev.Write([][]byte{bytes.Clone(buf[:n])}, 0); err != nil {
			return
		}
	}
}
