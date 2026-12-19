package nearby

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"
)

// This endpoint cannot pair devices. Both ends require a pinned identity,
// a separate local opt-in and a sync-specific TLS application protocol.
const syncPort = 47854
const protocol = "hvpn-sync/1"

type revision struct {
	Digest string
	Size   int64
}

func (p pipe) syncSession(q params) error {
	local, err := localAddress(q.Local)
	if err != nil {
		return err
	}
	cert, self, err := identity(q.Dir)
	if err != nil {
		return err
	}
	ip := net.IP(local.AsSlice())
	if q.Op == "pull" {
		peer, ok := trusted(q.Dir, q.Pin)
		if !ok {
			return mismatch
		}
		addr, err := netip.ParseAddrPort(peer.Address)
		if err != nil || !private(addr.Addr()) {
			return invalid
		}
		finder := lookup{local, syncPort, self}
		return finder.connect(q.Dir, q.Pin, netip.AddrPortFrom(addr.Addr(), syncPort), func(conn net.Conn, _ netip.AddrPort) error {
			return p.syncConn(q, conn, cert)
		})
	}
	if len(q.Pins) == 0 {
		return rejected
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip, Port: syncPort})
	if err != nil {
		return err
	}
	defer l.Close()
	stop := (lookup{local, syncPort, self}).respond(q.Dir, q.Pins, syncPort)
	// Return control regularly to re-evaluate the active network and grants.
	l.SetDeadline(time.Now().Add(60 * time.Second))
	c, err := l.AcceptTCP()
	stop()
	if err != nil {
		if n, ok := err.(net.Error); ok && n.Timeout() {
			return p.send(event{"event": "idle"})
		}
		return err
	}
	defer c.Close()
	if !private(c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()) {
		return invalid
	}
	return p.syncConn(q, c, cert)
}

func (p pipe) syncConn(q params, c net.Conn, cert tls.Certificate) error {
	publishing := q.Op == "publish"
	var pin string
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{protocol},
		SessionTicketsDisabled: true,
		// Self-signed keys are pinned here instead of using public roots.
		InsecureSkipVerify: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if s.NegotiatedProtocol != protocol || len(s.PeerCertificates) != 1 {
				return mismatch
			}
			pin = fingerprint(s.PeerCertificates[0])
			if pin == fingerprint(cert.Leaf) {
				return mismatch
			}
			if publishing && !slices.Contains(q.Pins, pin) || !publishing && pin != q.Pin {
				return mismatch
			}
			if _, ok := trusted(q.Dir, pin); !ok {
				return mismatch
			}
			return nil
		},
	}
	c.SetDeadline(time.Now().Add(8 * time.Second))
	var conn *tls.Conn
	if publishing {
		conn = tls.Server(c, cfg)
	} else {
		conn = tls.Client(c, cfg)
	}
	if err := conn.Handshake(); err != nil {
		return handshakeError{err}
	}
	defer conn.Close()
	c.SetDeadline(time.Now().Add(4 * time.Minute))
	wire := pipe{bufio.NewReader(conn), conn}
	var h revision
	if publishing {
		var last revision
		if e := wire.read(&last); e != nil {
			return e
		}
		if len(last.Digest) > 64 {
			return invalid
		}
		// The peer never supplies a selection, filename, local ID, or identity.
		if e := p.send(event{"event": "request", "pin": pin, "digest": last.Digest}); e != nil {
			return e
		}
		if e := p.read(&h); e != nil {
			return e
		}
		if _, ok := trusted(q.Dir, pin); !ok {
			return rejected
		}
		if h.Size < 0 || h.Size > maxSize || h.Digest == "" || len(h.Digest) > 64 || h.Size == 0 && last.Digest != h.Digest {
			return invalid
		}
		if e := wire.send(h); e != nil {
			return e
		}
		if h.Size > 0 {
			if _, e := io.CopyN(conn, p.Reader, h.Size); e != nil {
				return e
			}
			var reply ack
			if e := wire.read(&reply); e != nil {
				return e
			}
			if !reply.OK {
				return rejected
			}
		}
	} else {
		if e := wire.send(revision{Digest: q.Digest}); e != nil {
			return e
		}
		if e := wire.read(&h); e != nil {
			return e
		}
		if h.Size < 0 || h.Size > maxSize || h.Digest == "" || len(h.Digest) > 64 || h.Size == 0 && h.Digest != q.Digest {
			return invalid
		}
		if h.Size > 0 {
			if e := p.send(event{"event": "data", "size": h.Size, "digest": h.Digest}); e != nil {
				return e
			}
			if _, e := io.CopyN(p.Writer, wire.Reader, h.Size); e != nil {
				return e
			}
			var reply ack
			if e := p.read(&reply); e != nil {
				return e
			}
			if !reply.OK {
				return rejected
			}
			if e := wire.send(reply); e != nil {
				return e
			}
		}
	}
	// Both sides have authenticated and acknowledged this revision,
	// including a no-op check. Never trust the address in a discovery frame.
	result := event{"event": "done", "digest": h.Digest, "pin": pin, "size": h.Size}
	if remote, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		if address := refreshAddress(q.Dir, pin, remote.AddrPort().Addr().Unmap()); address != "" {
			result["address"] = address
		}
	}
	return p.send(result)
}
