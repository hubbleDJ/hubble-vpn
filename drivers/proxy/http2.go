package proxy

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"sync"

	"golang.org/x/net/http2"
)

// Keep HTTP/2 bound to the exact protected socket. NewClientConn never
// resolves or redials the destination on a default transport.
func openHTTP2(raw *tls.Conn, r Remote, addr string) (net.Conn, error) {
	if raw.ConnectionState().NegotiatedProtocol != "h2" {
		return nil, errHandshake
	}
	tr := &http2.Transport{DisableCompression: true, MaxHeaderListSize: 32768}
	cc, err := tr.NewClientConn(raw)
	if err != nil {
		return nil, errHandshake
	}
	rd, wr := io.Pipe()
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Scheme: "https", Host: addr}, Host: addr, Header: http.Header{}, Body: rd, ContentLength: -1}
	req.SetBasicAuth(r.Settings.User, r.Settings.Password)
	req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
	req.Header.Del("Authorization")
	req.Header.Set("User-Agent", runtime.GOOS+" Hubble")
	naive := r.Protocol == "naive"
	if naive {
		req.Header.Set("Padding", rand.Text())
	}
	resp, err := cc.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusOK || (naive && resp.Header.Get("Padding") == "") {
		wr.Close()
		if resp != nil {
			resp.Body.Close()
		}
		cc.Close()
		return nil, errHandshake
	}
	s := &h2Flow{Conn: raw, client: cc, writer: wr, reader: resp.Body}
	if naive {
		s.readLeft = 8
		s.writeLeft = 8
	}
	return s, nil
}

type h2Flow struct {
	net.Conn
	client              *http2.ClientConn
	writer              *io.PipeWriter
	reader              io.ReadCloser
	readMu, writeMu     sync.Mutex
	readLeft, writeLeft int
	remaining           []byte
}

func (s *h2Flow) Close() error {
	s.writer.Close()
	s.reader.Close()
	return s.client.Close()
}

func (s *h2Flow) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	n := 0
	for s.writeLeft > 0 && len(p) > 0 {
		var pad [1]byte
		rand.Read(pad[:])
		size := min(16384, len(p))
		frame := make([]byte, 3+size+int(pad[0]))
		binary.BigEndian.PutUint16(frame, uint16(size))
		frame[2] = pad[0]
		copy(frame[3:], p[:size])
		if _, err := s.writer.Write(frame); err != nil {
			return n, err
		}
		s.writeLeft--
		n += size
		p = p[size:]
	}
	if len(p) == 0 {
		return n, nil
	}
	rest, err := s.writer.Write(p)
	return n + rest, err
}

func (s *h2Flow) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	for len(s.remaining) == 0 && s.readLeft > 0 {
		var h [3]byte
		if _, err := io.ReadFull(s.reader, h[:]); err != nil {
			return 0, err
		}
		size := int(binary.BigEndian.Uint16(h[:]))
		frame := make([]byte, size+int(h[2]))
		if _, err := io.ReadFull(s.reader, frame); err != nil {
			return 0, err
		}
		s.remaining = frame[:size]
		s.readLeft--
	}
	if len(s.remaining) == 0 {
		return s.reader.Read(p)
	}
	n := copy(p, s.remaining)
	s.remaining = s.remaining[n:]
	return n, nil
}
