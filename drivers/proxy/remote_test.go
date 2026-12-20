package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"hvpn/core"
	"lukechampine.com/blake3"
)

// Only the outer dial is remapped to loopback. The peer must receive
// the requested destination and echo the challenge through the real wire.
type labRoute string
type labSocket struct{ net.Conn }

func (s labSocket) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("192.0.2.11"), Port: 443}
}
func (d labRoute) DialContext(ctx context.Context, n, a string) (net.Conn, error) {
	if a != "example.com:443" {
		return nil, core.ErrDestination
	}
	c, err := (&net.Dialer{}).DialContext(ctx, n, string(d))
	if err != nil {
		return nil, err
	}
	return labSocket{c}, nil
}
func take(r io.Reader, n int) []byte {
	b := make([]byte, n)
	if _, e := io.ReadFull(r, b); e != nil {
		return nil
	}
	return b
}
func readFrame(r io.Reader, cmd byte) []byte {
	h := take(r, 7)
	if len(h) != 7 || h[0] != cmd {
		return nil
	}
	return take(r, int(binary.BigEndian.Uint16(h[5:])))
}
func serveProxy(c net.Conn, r Remote) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	user, pass := r.Settings.User, r.Settings.Password
	dst := []byte{3, 4, 't', 'e', 's', 't', 0, 80}
	switch r.Protocol {
	case "http", "https":
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil || req.Method != "CONNECT" || req.Host != "test:80" || req.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)) {
			return
		}
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
	case "socks5":
		if !bytes.Equal(take(c, 3), []byte{5, 1, 2}) {
			return
		}
		c.Write([]byte{5, 2})
		auth := append(append([]byte{1, byte(len(user))}, user...), byte(len(pass)))
		auth = append(auth, pass...)
		if !bytes.Equal(take(c, len(auth)), auth) {
			return
		}
		c.Write([]byte{1, 0})
		if !bytes.Equal(take(c, 11), append([]byte{5, 1, 0}, dst...)) {
			return
		}
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	case "anytls":
		auth := sha256.Sum256([]byte(pass))
		if !bytes.Equal(take(c, 34), append(auth[:], 0, 0)) || readFrame(c, 4) == nil || readFrame(c, 1) == nil || !bytes.Equal(readFrame(c, 2), dst) {
			return
		}
		msg := readFrame(c, 2)
		if msg == nil {
			return
		}
		c.Write(append([]byte{2, 0, 0, 0, 1, 0, byte(len(msg))}, msg...))
		return
	}
	io.Copy(c, c)
}
func serveLegacy(ctx context.Context, q *quic.Conn, r Remote) {
	e := r.Settings
	if r.Protocol == "tuic4" {
		auth, err := q.AcceptUniStream(ctx)
		if err != nil {
			return
		}
		sum := blake3.Sum256([]byte(e.Password))
		if !bytes.Equal(take(auth, 34), append([]byte{4, 0}, sum[:]...)) {
			return
		}
		c, err := q.AcceptStream(ctx)
		if err != nil || !bytes.Equal(take(c, 10), []byte{4, 1, 0, 4, 't', 'e', 's', 't', 0, 80}) {
			return
		}
		c.Write([]byte{4, 255, 0})
		io.Copy(c, c)
		return
	}
	auth, err := q.AcceptStream(ctx)
	if err != nil {
		return
	}
	hello := take(auth, 19)
	if len(hello) != 19 || hello[0] != 3 || binary.BigEndian.Uint64(hello[1:]) != 1250000 || binary.BigEndian.Uint64(hello[9:]) != 2500000 ||
		string(take(auth, int(binary.BigEndian.Uint16(hello[17:])))) != e.Password {
		return
	}
	hello[0] = 1
	hello[17] = 0
	hello[18] = 0
	auth.Write(hello)
	c, err := q.AcceptStream(ctx)
	if err != nil || !bytes.Equal(take(c, 9), []byte{0, 0, 4, 't', 'e', 's', 't', 0, 80}) {
		return
	}
	c.Write([]byte{1, 0, 0, 0, 0, 0, 0})
	io.Copy(c, c)
}

func serveTUIC(ctx context.Context, q *quic.Conn, e Endpoint) {
	s, err := q.AcceptUniStream(ctx)
	if err != nil {
		return
	}
	buf := take(s, 50)
	id, _ := hex.DecodeString(e.User)
	tlsState := q.ConnectionState().TLS
	auth, err := tlsState.ExportKeyingMaterial(string(id), []byte(e.Password), 32)
	if err != nil || !bytes.Equal(buf, append(append([]byte{5, 0}, id...), auth...)) {
		return
	}
	stream, err := q.AcceptStream(ctx)
	if err != nil {
		return
	}
	if !bytes.Equal(take(stream, 10), []byte{5, 1, 0, 4, 't', 'e', 's', 't', 0, 80}) {
		return
	}
	io.Copy(stream, stream)
}
func TestRemoteExchange(t *testing.T) {
	ts := httptest.NewTLSServer(nil)
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	cfg := &tls.Config{Certificates: ts.TLS.Certificates, NextProtos: []string{"h3", "hysteria"}}
	for _, kind := range []string{"http", "https", "socks5", "anytls", "tuic5", "tuic4", "hy1"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			r := Remote{Protocol: kind, Settings: Endpoint{Address: "example.com", Port: 443, User: rand.Text(), Password: rand.Text()}}
			if kind == "anytls" {
				r.Settings.User = ""
			}
			var dest string
			if kind == "tuic5" || kind == "tuic4" || kind == "hy1" {
				id := make([]byte, 16)
				rand.Read(id)
				r.Settings.User = hex.EncodeToString(id)
				if kind != "tuic5" {
					r.Settings.User = ""
				}
				if kind == "hy1" {
					r.Settings.Up = 10
					r.Settings.Down = 20
				}
				listener, err := quic.ListenAddr("127.0.0.1:0", cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				dest = listener.Addr().String()
				go func() {
					for {
						q, err := listener.Accept(ctx)
						if err != nil {
							return
						}
						if kind == "tuic5" {
							go serveTUIC(ctx, q, r.Settings)
						} else {
							go serveLegacy(ctx, q, r)
						}
					}
				}()
			} else {
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				dest = listener.Addr().String()
				go func() {
					for {
						c, err := listener.Accept()
						if err != nil {
							return
						}
						if kind == "https" || kind == "anytls" {
							c = tls.Server(c, cfg)
						}
						go serveProxy(c, r)
					}
				}()
			}
			for range 2 {
				s, err := NewRemote(r, labRoute(dest), roots)
				if err != nil {
					t.Fatal(err)
				}
				attempt, stop := context.WithCancel(ctx)
				c, err := s.DialContext(attempt, "tcp", "test:80")
				stop()
				if err != nil {
					t.Fatal("dial", err)
				}
				c.SetDeadline(time.Now().Add(4 * time.Second))
				challenge := []byte(rand.Text())
				if _, err = c.Write(challenge); err != nil || !bytes.Equal(take(c, len(challenge)), challenge) {
					t.Fatal("no echo")
				}
				if kind != "socks5" {
					if _, err = s.DialContext(ctx, "udp", "test:80"); !errors.Is(err, core.ErrNetwork) {
						t.Fatal("UDP fallback")
					}
				}
				s.Close()
				s.Close()
				c.Close()
				if _, err = s.DialContext(ctx, "tcp", "test:80"); err == nil {
					t.Fatal("session survived Close")
				}
			}
			if kind != "http" && kind != "socks5" {
				s, _ := NewRemote(r, labRoute(dest), x509.NewCertPool())
				defer s.Close()
				if _, err := s.DialContext(ctx, "tcp", "test:80"); err == nil {
					t.Fatal("accepted untrusted peer")
				}
			}
		})
	}
}

func TestH2Exchange(t *testing.T) {
	for _, scheme := range []string{"naive+https", "trusttunnel"} {
		t.Run(scheme, func(t *testing.T) {
			user, pass := rand.Text(), rand.Text()
			r, err := ParseRemote(scheme + "://" + user + ":" + pass + "@example.com:443")
			if err != nil {
				t.Fatal("import")
			}
			ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.ProtoMajor != 2 || req.Method != "CONNECT" || req.Host != "test:80" || req.UserAgent() == "" ||
					req.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)) {
					w.WriteHeader(403)
					return
				}
				if scheme == "naive+https" {
					if req.Header.Get("Padding") == "" {
						return
					}
					w.Header().Set("Padding", "negotiated")
				}
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				for i := range 10 {
					size := 4
					if scheme == "naive+https" && i < 8 {
						h := take(req.Body, 3)
						if len(h) != 3 || binary.BigEndian.Uint16(h) != 4 {
							return
						}
						size += int(h[2])
					}
					b := take(req.Body, size)
					if len(b) != size || string(b[:4]) != "ping" {
						return
					}
					if scheme == "naive+https" && i < 8 {
						w.Write([]byte{0, 4, 1, 'p', 'o', 'n', 'g', 0})
					} else {
						w.Write([]byte("pong"))
					}
					w.(http.Flusher).Flush()
				}
			}))
			ts.EnableHTTP2 = true
			ts.StartTLS()
			defer ts.Close()
			roots := x509.NewCertPool()
			roots.AddCert(ts.Certificate())
			for range 2 {
				s, err := NewRemote(r, labRoute(ts.Listener.Addr().String()), roots)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				c, err := s.DialContext(ctx, "tcp", "test:80")
				cancel()
				if err != nil {
					t.Fatal("http2 dial", err)
				}
				c.SetDeadline(time.Now().Add(3 * time.Second))
				for i := range 10 {
					if _, err = c.Write([]byte("ping")); err != nil || string(take(c, 4)) != "pong" {
						t.Fatal("bad h2 response", i)
					}
				}
				s.Close()
				c.Close()
			}
		})
	}
}
