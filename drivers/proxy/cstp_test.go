package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hvpn/core"
)

// Independent loopback gateway. The UDP responder reverses IPv4 addresses
// and ports, preserving both checksums, then returns the packet through CSTP.
func TestCSTPGateway(t *testing.T) {
	ts := httptest.NewTLSServer(nil)
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: ts.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	user, password, token := rand.Text(), rand.Text(), rand.Text()
	r, err := ParseRemote("anyconnect://example.com")
	if err != nil {
		t.Fatal(err)
	}
	route := labRoute(listener.Addr().String())
	if _, err := OpenCSTP(t.Context(), r, route, roots, user, password); err != core.ErrAuth {
		t.Fatal("not bound to authority")
	}
	for round := range 3 {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		done := make(chan bool, 1)
		go func() {
			success := false
			defer func() { done <- success }()
			c, err := listener.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			rd := bufio.NewReader(c)
			for i := range 2 {
				req, err := http.ReadRequest(rd)
				if err != nil || req.Method != "POST" {
					return
				}
				data, _ := io.ReadAll(req.Body)
				req.Body.Close()
				if i == 0 && bytes.Contains(data, []byte(password)) {
					return
				}
				reply := "<config-auth type=\"auth-request\"><auth><form action=\"/\"><input name=\"username\" type=\"text\"/><input name=\"password\" type=\"password\"/></form></auth></config-auth>"
				if round == 2 {
					reply = "<config-auth type=\"auth-request\"><opaque/></config-auth>"
				}
				if i == 1 {
					if !bytes.Contains(data, []byte(password)) || !bytes.Contains(data, []byte(user)) {
						return
					}
					reply = "<config-auth type=\"complete\"><session-token>" + token + "</session-token></config-auth>"
				}
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(reply), reply)
				if round == 2 {
					_, err := rd.ReadByte()
					success = err != nil
					return
				}
			}
			req, err := http.ReadRequest(rd)
			if err != nil || req.Method != "CONNECT" || req.RequestURI != "/CSCOSSLC/tunnel" || req.Header.Get("Cookie") != "webvpn="+token {
				return
			}
			io.WriteString(c, "HTTP/1.1 200 OK\r\nX-CSTP-Address: 10.30.0.2\r\nX-CSTP-DNS: 10.30.0.1\r\nX-CSTP-MTU: 1280\r\n\r\n")
			h := take(rd, 8)
			if len(h) != 8 || string(h[:4]) != "STF\x01" || h[6] != 0 {
				return
			}
			b := take(rd, int(binary.BigEndian.Uint16(h[4:])))
			if len(b) < 28 || b[9] != 17 || string(b[28:]) != "echo" {
				return
			}
			for i := range 4 {
				b[12+i], b[16+i] = b[16+i], b[12+i]
			}
			b[20], b[21], b[22], b[23] = b[22], b[23], b[20], b[21]
			c.Write(append(h, b...))
			success = true
			rd.ReadByte()
		}()
		s, err := OpenCSTP(ctx, r, route, roots, user+"@example.com:443", password)
		cancel()
		if round == 2 {
			if err != core.ErrAuth || !<-done {
				t.Fatal("unsupported auth submitted")
			}
			continue
		}
		if err != nil {
			t.Fatal("establish", err)
		}
		conn, err := s.DialContext(t.Context(), "udp", "10.30.0.1:7777")
		if err != nil {
			t.Fatal("stack")
		}
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		conn.Write([]byte("echo"))
		buf := make([]byte, 32)
		n, err := conn.Read(buf)
		conn.Close()
		s.Close()
		s.Close()
		if !<-done || err != nil || string(buf[:n]) != "echo" {
			t.Fatal("bad echo")
		}
	}
}
