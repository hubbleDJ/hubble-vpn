package nearby

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const port = 47852
const maxSize = (192 << 20) + 49
const qrPrefix = "hvpn:lan:1/"

type params struct {
	Op, Dir, Name, Local, Target, Pin, Digest string
	Pins                                      []string
}
type event map[string]any
type pipe struct {
	*bufio.Reader
	io.Writer
}

func (p pipe) read(value any) error {
	line, err := p.ReadSlice('\n')
	if err != nil {
		return err
	}
	return json.Unmarshal(line, value)
}
func (p pipe) send(value any) error { return json.NewEncoder(p.Writer).Encode(value) }

var (
	invalid   = errors.New("invalid")
	mismatch  = errors.New("mismatch")
	rejected  = errors.New("rejected")
	noNetwork = errors.New("network")
)

func private(ip netip.Addr) bool { return ip.Is4() && ip.IsPrivate() }

func localAddress(local string) (netip.Addr, error) {
	if local != "" {
		if ip, err := netip.ParseAddr(local); err == nil && private(ip) {
			return ip, nil
		}
		return netip.Addr{}, noNetwork
	}
	// macOS physical Ethernet and Wi-Fi interfaces, never a VPN/utun.
	interfaces, _ := net.Interfaces()
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || !strings.HasPrefix(i.Name, "en") {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && private(p.Addr()) {
				return p.Addr(), nil
			}
		}
	}
	return netip.Addr{}, noNetwork
}

func destination(q params) (netip.AddrPort, string, string, error) {
	addr, pin, ticket := strings.TrimSpace(q.Target), q.Pin, ""
	if rest, ok := strings.CutPrefix(addr, qrPrefix); ok {
		fields := strings.Split(rest, "/")
		if len(fields) != 3 || !validPin(fields[1]) || pin != "" {
			return netip.AddrPort{}, "", "", invalid
		}
		addr, pin, ticket = fields[0], fields[1], fields[2]
		if b, e := encoding.DecodeString(ticket); e != nil || len(b) != 24 {
			return netip.AddrPort{}, "", "", invalid
		}
	}
	if !strings.Contains(addr, ":") {
		addr = fmt.Sprintf("%s:%d", addr, port)
	}
	ap, e := netip.ParseAddrPort(addr)
	if e != nil || !private(ap.Addr()) || ap.Port() < 1024 || pin != "" && !validPin(pin) {
		return netip.AddrPort{}, "", "", invalid
	}
	return ap, pin, ticket, nil
}

func (p pipe) run(q params) error {
	if !filepath.IsAbs(q.Dir) {
		return invalid
	}
	if err := os.MkdirAll(q.Dir, 0700); err != nil {
		return err
	}
	switch q.Op {
	case "list":
		peers, e := list(q.Dir)
		if e != nil {
			return e
		}
		return p.send(event{"event": "devices", "devices": peers})
	case "forget":
		if !validPin(q.Pin) {
			return invalid
		}
		err := withPeerLock(q.Dir, func() error { return os.Remove(filepath.Join(q.Dir, "peer-"+q.Pin)) })
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		return p.send(event{"event": "done"})
	case "publish", "pull":
		return p.syncSession(q)
	case "send", "receive":
	default:
		return invalid
	}
	local, err := localAddress(q.Local)
	if err != nil {
		return err
	}
	cert, self, err := identity(q.Dir)
	if err != nil {
		return err
	}
	ip := net.IP(local.AsSlice())
	if q.Op == "send" {
		ap, pin, ticket, e := destination(q)
		if e != nil {
			return e
		}
		if q.Pin != "" {
			finder := lookup{local, port, self}
			return finder.connect(q.Dir, pin, ap, func(c net.Conn, actual netip.AddrPort) error {
				return p.exchange(q, c, cert, actual.String(), pin, "")
			})
		}
		dial := net.Dialer{Timeout: 9 * time.Second, LocalAddr: &net.TCPAddr{IP: ip}}
		c, e := dial.Dial("tcp4", ap.String())
		if e != nil {
			return e
		}
		defer c.Close()
		return p.exchange(q, c, cert, ap.String(), pin, ticket)
	}
	listener, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip, Port: port})
	if e != nil {
		listener, e = net.ListenTCP("tcp4", &net.TCPAddr{IP: ip})
	}
	if e != nil {
		return e
	}
	defer listener.Close()
	token := make([]byte, 24)
	rand.Read(token)
	ticket := encoding.EncodeToString(token)
	devices, _ := list(q.Dir)
	var pins []string
	for _, d := range devices {
		pins = append(pins, d.Pin)
	}
	stop := (lookup{local, port, self}).respond(q.Dir, pins, listener.Addr().(*net.TCPAddr).AddrPort().Port())
	addr := listener.Addr().String()
	if err = p.send(event{"event": "ready", "address": addr, "qr": qrPrefix + addr + "/" + self + "/" + ticket}); err != nil {
		return err
	}
	listener.SetDeadline(time.Now().Add(3 * time.Minute))
	c, err := listener.AcceptTCP()
	stop()
	if err != nil {
		return err
	}
	listener.Close()
	defer c.Close()
	remote := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	if !private(remote) {
		return invalid
	}
	return p.exchange(q, c, cert, netip.AddrPortFrom(remote, port).String(), "", ticket)
}

type hello struct {
	Version      int
	Name, Ticket string
}
type decision struct{ Allow, Remember bool }
type header struct{ Size int64 }
type ack struct{ OK bool }

func (p pipe) exchange(q params, c net.Conn, cert tls.Certificate, address, pin, ticket string) error {
	sending := q.Op == "send"
	// Self-signed per-device certificates. Authenticate the TLS key through
	// an out-of-band pin or by comparing the live channel code on BOTH screens.
	// No catalog or pairing ticket is written before verifying the target pin.
	config := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		SessionTicketsDisabled: true, ClientAuth: tls.RequireAnyClientCert, InsecureSkipVerify: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) != 1 {
				return mismatch
			}
			if pin != "" && fingerprint(s.PeerCertificates[0]) != pin {
				return mismatch
			}
			return nil
		}}
	c.SetDeadline(time.Now().Add(12 * time.Second))
	var conn *tls.Conn
	if sending {
		conn = tls.Client(c, config)
	} else {
		conn = tls.Server(c, config)
	}
	if err := conn.Handshake(); err != nil {
		return handshakeError{err}
	}
	defer conn.Close()
	state := conn.ConnectionState()
	remotePin := fingerprint(state.PeerCertificates[0])
	if remotePin == fingerprint(cert.Leaf) {
		return mismatch
	}
	secret, err := state.ExportKeyingMaterial("EXPORTER-HVPN-nearby-v1", nil, 8)
	if err != nil {
		return err
	}
	code := fmt.Sprintf("%06d", binary.BigEndian.Uint64(secret)%1000000)
	wire := pipe{bufio.NewReader(conn), conn}
	mine := hello{Version: 1, Name: label(q.Name)}
	var other hello
	if sending {
		mine.Ticket = ticket
		if err = wire.send(mine); err != nil {
			return err
		}
	}
	if err = wire.read(&other); err != nil {
		return err
	}
	if other.Version != 1 {
		return invalid
	}
	if !sending {
		if other.Ticket != "" && subtle.ConstantTimeCompare([]byte(ticket), []byte(other.Ticket)) != 1 {
			return mismatch
		}
		if err = wire.send(mine); err != nil {
			return err
		}
	}
	d := device{label(other.Name), address, remotePin}
	old, known := trusted(q.Dir, remotePin)
	if known {
		d.Name = old.Name
	}
	c.SetDeadline(time.Now().Add(2 * time.Minute))
	if err = p.send(event{"event": "peer", "name": d.Name, "code": code, "trusted": known, "pin": remotePin}); err != nil {
		return err
	}
	var answer decision
	if err = p.read(&answer); err != nil {
		return err
	}
	if err = wire.send(ack{answer.Allow}); err != nil {
		return err
	}
	if !answer.Allow {
		return rejected
	}
	var reply ack
	if err = wire.read(&reply); err != nil {
		return err
	}
	if !reply.OK {
		return rejected
	}
	c.SetDeadline(time.Now().Add(3 * time.Minute))
	if sending {
		if err = p.send(event{"event": "send"}); err != nil {
			return err
		}
		var h header
		if err = p.read(&h); err != nil {
			return err
		}
		if h.Size <= 0 || h.Size > maxSize {
			return invalid
		}
		if err = wire.send(h); err != nil {
			return err
		}
		if _, err = io.CopyN(conn, p.Reader, h.Size); err != nil {
			return err
		}
		var received ack
		if err = wire.read(&received); err != nil {
			return err
		}
		if !received.OK {
			return rejected
		}
	} else {
		var h header
		if err = wire.read(&h); err != nil {
			return err
		}
		if h.Size <= 0 || h.Size > maxSize {
			return invalid
		}
		if err = p.send(event{"event": "data", "size": h.Size}); err != nil {
			return err
		}
		if _, err = io.CopyN(p.Writer, wire.Reader, h.Size); err != nil {
			return err
		}
		var received ack
		if err = p.read(&received); err != nil {
			return err
		}
		if !received.OK {
			return rejected
		}
		if err = wire.send(received); err != nil {
			return err
		}
	}
	failed := false
	if answer.Remember || known {
		// A concurrent "forget" must not be reversed by a finishing transfer.
		failed = withPeerLock(q.Dir, func() error {
			if _, still := trusted(q.Dir, remotePin); known && !still {
				return rejected
			}
			return remember(q.Dir, d)
		}) != nil
	}
	return p.send(event{"event": "done", "saveFailed": failed})
}

// Run handles exactly one request. Errors never contain a token, archive or key.
func Run(in io.Reader, out io.Writer) {
	p := pipe{bufio.NewReaderSize(in, 16384), out}
	var q params
	err := p.read(&q)
	if err == nil {
		err = p.run(q)
	}
	if err == nil {
		return
	}
	reason := "connection"
	var n net.Error
	switch {
	case errors.Is(err, invalid), errors.Is(err, mismatch), errors.Is(err, rejected), errors.Is(err, noNetwork):
		reason = err.Error()
	case errors.As(err, &n) && n.Timeout():
		reason = "timeout"
	}
	p.send(event{"event": "error", "reason": reason})
}
