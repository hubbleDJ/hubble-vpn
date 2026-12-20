package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"github.com/apernet/quic-go"
	"io"
	"lukechampine.com/blake3"
	"net"
	"sync"
)

// A connected socket provided by Hubble keeps QUIC on the physical
// network even when the OS would otherwise route UDP back into the TUN.
type connectedPacket struct{ net.Conn }

func (p connectedPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, e := p.Read(b)
	return n, p.RemoteAddr(), e
}
func (p connectedPacket) WriteTo(b []byte, _ net.Addr) (int, error) { return p.Write(b) }

func destination(addr string, tuic bool) ([]byte, error) {
	host, port, err := split(addr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	var b []byte
	switch {
	case ip == nil:
		kind := byte(3)
		if tuic {
			kind = 0
		}
		b = append([]byte{kind, byte(len(host))}, host...)
	case ip.To4() != nil:
		b = append([]byte{1}, ip.To4()...)
	default:
		kind := byte(4)
		if tuic {
			kind = 2
		}
		b = append([]byte{kind}, ip.To16()...)
	}
	return binary.BigEndian.AppendUint16(b, port), nil
}

type tuicFlow struct {
	*quic.Stream
	conn *quic.Conn
	raw  net.Conn
}

func (f *tuicFlow) LocalAddr() net.Addr  { return f.raw.LocalAddr() }
func (f *tuicFlow) RemoteAddr() net.Addr { return f.raw.RemoteAddr() }
func (f *tuicFlow) Close() error {
	f.Stream.CancelRead(0)
	_ = f.Stream.Close()
	_ = f.conn.CloseWithError(0, "")
	return f.raw.Close()
}

// TUIC v5 uses a TLS exporter. TUIC v4 and Hysteria v1 have distinct handshakes.
func openQUIC(ctx context.Context, raw net.Conn, cfg *tls.Config, r Remote, addr string) (net.Conn, error) {
	e := r.Settings
	if r.Protocol == "hy1" && len(cfg.NextProtos) == 0 {
		cfg.NextProtos = []string{"hysteria"}
	}
	target, err := destination(addr, true)
	if err != nil {
		return nil, err
	}
	if len(cfg.NextProtos) == 0 {
		cfg.NextProtos = []string{"h3"}
	}
	cfg.MinVersion = tls.VersionTLS13
	q, err := quic.Dial(ctx, connectedPacket{raw}, raw.RemoteAddr(), cfg, &quic.Config{EnableDatagrams: r.Protocol == "hy1", MaxIncomingStreams: -1, MaxIncomingUniStreams: -1})
	if err != nil {
		return nil, errHandshake
	}
	ok := false
	defer func() {
		if !ok {
			q.CloseWithError(0, "")
		}
	}()
	if r.Protocol == "hy1" {
		stream, err := hysteria1(ctx, q, e, addr)
		if err != nil {
			return nil, errHandshake
		}
		ok = true
		return &tuicFlow{stream, q, raw}, nil
	}
	var payload []byte
	if r.Protocol == "tuic4" {
		token := blake3.Sum256([]byte(e.Password))
		payload = append([]byte{4, 0}, token[:]...)
	} else {
		state := q.ConnectionState().TLS
		id := e.uuid()
		token, err := state.ExportKeyingMaterial(string(id), []byte(e.Password), 32)
		if err != nil {
			return nil, errHandshake
		}
		payload = append(append([]byte{5, 0}, id...), token...)
	}
	auth, err := q.OpenUniStreamSync(ctx)
	if err != nil {
		return nil, errHandshake
	}
	if _, err = auth.Write(payload); err != nil || auth.Close() != nil {
		return nil, errHandshake
	}
	stream, err := q.OpenStreamSync(ctx)
	if err != nil {
		return nil, errHandshake
	}
	if _, err = stream.Write(append([]byte{payload[0], 1}, target...)); err != nil {
		return nil, errHandshake
	}
	if r.Protocol == "tuic4" {
		var reply [3]byte
		if _, err = io.ReadFull(stream, reply[:]); err != nil || reply != [3]byte{4, 255, 0} {
			return nil, errHandshake
		}
	}
	ok = true
	return &tuicFlow{stream, q, raw}, nil
}

// One AnyTLS stream per TLS connection. No global pool or cross-profile reuse.
type anyFlow struct {
	net.Conn
	read, write sync.Mutex
	pending     []byte
}

func (a *anyFlow) frame(cmd byte, id uint32, p []byte) error {
	a.write.Lock()
	defer a.write.Unlock()
	b := binary.BigEndian.AppendUint32([]byte{cmd}, id)
	b = binary.BigEndian.AppendUint16(b, uint16(len(p)))
	_, err := a.Conn.Write(append(b, p...))
	return err
}
func (a *anyFlow) Write(b []byte) (int, error) {
	count := 0
	for len(b) > 0 {
		n := min(16384, len(b))
		if err := a.frame(2, 1, b[:n]); err != nil {
			return count, err
		}
		count += n
		b = b[n:]
	}
	return count, nil
}
func (a *anyFlow) Read(b []byte) (int, error) {
	a.read.Lock()
	defer a.read.Unlock()
	for len(a.pending) == 0 {
		var h [7]byte
		if _, err := io.ReadFull(a.Conn, h[:]); err != nil {
			return 0, err
		}
		data := make([]byte, binary.BigEndian.Uint16(h[5:]))
		if _, err := io.ReadFull(a.Conn, data); err != nil {
			return 0, err
		}
		id := binary.BigEndian.Uint32(h[1:5])
		switch h[0] {
		case 0, 6, 9, 10:
		case 7:
			if len(data) > 0 || id != 1 {
				return 0, errHandshake
			}
		case 8:
			if err := a.frame(9, id, nil); err != nil {
				return 0, err
			}
		case 2:
			if id != 1 {
				return 0, errHandshake
			}
			a.pending = data
		case 3:
			return 0, io.EOF
		default:
			return 0, errHandshake
		}
	}
	n := copy(b, a.pending)
	a.pending = a.pending[n:]
	return n, nil
}
func openAnyTLS(c net.Conn, e Endpoint, addr string) (net.Conn, error) {
	dest, err := destination(addr, false)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(e.Password))
	if _, err = c.Write(append(digest[:], 0, 0)); err != nil {
		return nil, errHandshake
	}
	a := &anyFlow{Conn: c}
	if a.frame(4, 0, []byte("v=2\nclient=Hubble VPN\n")) != nil || a.frame(1, 1, nil) != nil || a.frame(2, 1, dest) != nil {
		return nil, errHandshake
	}
	return a, nil
}

// Hysteria 1.3.x, wire version 3, standard UDP transport. One connection
// per flow, with the requested rate ceiling and stock QUIC congestion control.
func hysteria1(ctx context.Context, q *quic.Conn, e Endpoint, addr string) (*quic.Stream, error) {
	host, port, err := split(addr)
	if err != nil {
		return nil, err
	}
	control, err := q.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	hello := binary.BigEndian.AppendUint64([]byte{3}, uint64(e.Up)*125000)
	hello = binary.BigEndian.AppendUint64(hello, uint64(e.Down)*125000)
	hello = binary.BigEndian.AppendUint16(hello, uint16(len(e.Password)))
	if _, err = control.Write(append(hello, e.Password...)); err != nil {
		return nil, err
	}
	accepted := func(s io.Reader, header int) bool {
		var buf [19]byte
		if _, err := io.ReadFull(s, buf[:header]); err != nil || buf[0] != 1 {
			return false
		}
		size := binary.BigEndian.Uint16(buf[header-2 : header])
		_, err := io.CopyN(io.Discard, s, int64(size))
		return err == nil
	}
	if !accepted(control, 19) {
		return nil, errHandshake
	}
	conn, err := q.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	req := binary.BigEndian.AppendUint16([]byte{0}, uint16(len(host)))
	req = binary.BigEndian.AppendUint16(append(req, host...), port)
	if _, err = conn.Write(req); err != nil || !accepted(conn, 7) {
		return nil, errHandshake
	}
	return conn, nil
}
