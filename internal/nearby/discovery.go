package nearby

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

// A targeted lookup, not a directory of devices. The UDP port identifies
// the service (manual receive or automatic sync). No hostname, persistent
// identifier or configuration goes into a datagram. The tags filter replies
// only: the existing pinned TLS handshake is always required.
var discoveryGroup = netip.MustParseAddr("239.255.47.85")

const (
	lookupVersion = "hvpn-lan-1"
	challengeSize = 16
	questionSize  = len(lookupVersion) + challengeSize + sha256.Size
	answerSize    = 2 + sha256.Size
)

type lookup struct {
	local   netip.Addr
	service uint16
	self    string
}

func (l lookup) group() netip.AddrPort {
	return netip.AddrPortFrom(discoveryGroup, l.service)
}

// Select by address, not interface enumeration (restricted on Android).
func (l lookup) socket(listen bool) (*net.UDPConn, error) {
	addr := netip.AddrPortFrom(l.local, 0)
	if listen {
		addr = netip.AddrPortFrom(netip.IPv4Unspecified(), l.service)
	}
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	raw, err := c.SyscallConn()
	if err == nil {
		var opt error
		err = raw.Control(func(fd uintptr) {
			if listen {
				group := unix.IPMreq{Multiaddr: discoveryGroup.As4(), Interface: l.local.As4()}
				opt = unix.SetsockoptIPMreq(int(fd), unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, &group)
			} else {
				opt = unix.SetsockoptInet4Addr(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_IF, l.local.As4())
				if opt == nil {
					opt = unix.SetsockoptByte(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 1)
				}
				if opt == nil {
					opt = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, 1)
				}
			}
		})
		if err == nil {
			err = opt
		}
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func lookupTag(nonce []byte, service uint16, caller, target string, endpoint netip.AddrPort, reply bool) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(lookupVersion))
	h.Write(nonce)
	h.Write(binary.BigEndian.AppendUint16(nil, service))
	h.Write([]byte(caller))
	h.Write([]byte(target))
	if reply {
		h.Write([]byte("answer"))
	}
	h.Write([]byte(endpoint.String()))
	return [sha256.Size]byte(h.Sum(nil))
}

func (l lookup) question(local netip.AddrPort, target string) []byte {
	q := make([]byte, questionSize)
	copy(q, lookupVersion)
	nonce := q[len(lookupVersion) : len(lookupVersion)+challengeSize]
	rand.Read(nonce)
	tag := lookupTag(nonce, l.service, l.self, target, local, false)
	copy(q[len(q)-sha256.Size:], tag[:])
	return q
}

func (l lookup) answer(q []byte, from netip.AddrPort, dir string, pins []string, tcp uint16) []byte {
	if len(q) != questionSize || string(q[:len(lookupVersion)]) != lookupVersion || !private(from.Addr()) || from.Port() < 1024 {
		return nil
	}
	nonce := q[len(lookupVersion) : len(lookupVersion)+challengeSize]
	for _, pin := range pins {
		if lookupTag(nonce, l.service, pin, l.self, from, false) != [sha256.Size]byte(q[len(q)-sha256.Size:]) {
			continue
		}
		if _, ok := trusted(dir, pin); !ok {
			return nil
		}
		tag := lookupTag(nonce, l.service, pin, l.self, netip.AddrPortFrom(l.local, tcp), true)
		return append(binary.BigEndian.AppendUint16(nil, tcp), tag[:]...)
	}
	return nil
}

func (l lookup) candidate(q, answer []byte, from netip.Addr, peer string) (netip.AddrPort, bool) {
	if len(answer) != answerSize || !private(from) {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(answer)
	if port < 1024 || (l.service == syncPort && port != syncPort) {
		return netip.AddrPort{}, false
	}
	addr := netip.AddrPortFrom(from, port)
	tag := lookupTag(q[len(lookupVersion):len(lookupVersion)+challengeSize], l.service, l.self, peer, addr, true)
	return addr, tag == [sha256.Size]byte(answer[2:])
}

// Discovery is best effort. A blocked multicast group must not prevent
// connections by saved address or QR. Close both sockets with the TCP listener.
func (l lookup) respond(dir string, pins []string, tcp uint16) func() {
	noop := func() {}
	if len(pins) == 0 {
		return noop
	}
	in, err := l.socket(true)
	if err != nil {
		return noop
	}
	out, err := l.socket(false)
	if err != nil {
		in.Close()
		return noop
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer out.Close()
		var buf [questionSize + 1]byte
		for {
			n, from, err := in.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			if a := l.answer(buf[:n], from, dir, pins, tcp); a != nil {
				out.WriteToUDPAddrPort(a, from)
			}
		}
	}()
	return func() { in.Close(); <-done }
}

func (l lookup) find(pin string) (netip.AddrPort, error) {
	c, err := l.socket(false)
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer c.Close()
	local := c.LocalAddr().(*net.UDPAddr).AddrPort()
	q := l.question(local, pin)
	var buf [answerSize + 1]byte
	for range 3 {
		c.SetDeadline(time.Now().Add(700 * time.Millisecond))
		if _, err = c.WriteToUDPAddrPort(q, l.group()); err != nil {
			return netip.AddrPort{}, err
		}
		for {
			n, from, e := c.ReadFromUDPAddrPort(buf[:])
			if e != nil {
				break
			}
			if addr, ok := l.candidate(q, buf[:n], from.Addr(), pin); ok {
				return addr, nil
			}
		}
	}
	return netip.AddrPort{}, noNetwork
}

// Never retry after verification. The native client may already have
// consumed a control message or installed the archive.
type handshakeError struct{ error }

func (e handshakeError) Unwrap() error { return e.error }

func (l lookup) connect(dir, pin string, cached netip.AddrPort, exchange func(net.Conn, netip.AddrPort) error) error {
	attempt := func(addr netip.AddrPort) error {
		if _, ok := trusted(dir, pin); !ok {
			return mismatch
		}
		dial := net.Dialer{LocalAddr: &net.TCPAddr{IP: l.local.AsSlice()}, Timeout: 4 * time.Second}
		conn, err := dial.Dial("tcp4", addr.String())
		if err != nil {
			return handshakeError{err}
		}
		defer conn.Close()
		return exchange(conn, addr)
	}
	err := attempt(cached)
	var failed handshakeError
	if !errors.As(err, &failed) {
		return err
	}
	if _, ok := trusted(dir, pin); !ok {
		return mismatch
	}
	next, e := l.find(pin)
	if e != nil || next == cached {
		return err
	}
	return attempt(next)
}
