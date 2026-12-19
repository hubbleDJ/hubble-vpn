package proxy_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"hvpn/core"
	"hvpn/drivers/proxy"
	"hvpn/internal/demo"
)

func TestThreeIndependentEgresses(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := demo.New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if failed := c.Start(ctx, nil); len(failed) > 0 {
		t.Fatal(failed)
	}
	sockets := map[string]net.Conn{}
	ids := map[uint64]bool{}
	for _, id := range []string{"office", "home", "personal"} {
		address := "db." + id + ".test:5432"
		conn, err := c.DialContext(ctx, "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		sockets[id] = conn
		reply, err := demo.Echo(conn)
		if err != nil || reply != id+" "+address+" ping" {
			t.Fatal(id, reply, err)
		}
		s, err := c.Status(id)
		if err != nil || s.SessionID == 0 || ids[s.SessionID] || s.Sent != 5 || s.Received != uint64(len(reply)+1) {
			t.Fatal("incorrect session or counters", s, err)
		}
		ids[s.SessionID] = true
	}
	if err := c.Disconnect("office"); err != nil {
		t.Fatal(err)
	}
	if _, err := demo.Echo(sockets["office"]); err == nil {
		t.Fatal("old connection survived disconnect")
	}
	for _, id := range []string{"home", "personal"} {
		if _, err := demo.Echo(sockets[id]); err != nil {
			t.Fatal(id, err)
		}
		s, _ := c.Status(id)
		if s.Sent != 10 || !ids[s.SessionID] {
			t.Fatal("unexpected session change", s)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := demo.Echo(sockets["home"]); err == nil {
		t.Fatal("socket survived close")
	}
}

func TestProxyDestination(t *testing.T) {
	for _, tc := range []struct{ protocol, gateway, name string }{
		{proxy.SOCKS5, demo.Office, "office"}, {proxy.HTTPConnect, demo.Personal, "personal"},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			d, err := proxy.New(tc.protocol, "test.invalid:80", demo.Network{})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			s, err := d.Open(ctx, core.Target{Node: core.Node{Address: tc.gateway}})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			for _, addr := range []string{"192.0.2.1:8080", "[2001:db8::1]:80", "name.test:443"} {
				conn, err := s.DialContext(ctx, "tcp", addr)
				if err != nil {
					t.Fatal(addr, err)
				}
				reply, err := demo.Echo(conn)
				conn.Close()
				if err != nil || reply != tc.name+" "+addr+" ping" {
					t.Fatal(reply, err)
				}
			}
			if _, err := s.DialContext(ctx, "udp", "name.test:53"); err != core.ErrNetwork {
				t.Fatal(err)
			}
		})
	}
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

func (f dialFunc) DialContext(ctx context.Context, n, a string) (net.Conn, error) {
	return f(ctx, n, a)
}

func TestNoExternalGateway(t *testing.T) {
	d, err := proxy.New(proxy.SOCKS5, "check.test:443", dialFunc(func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("gateway validation bypassed")
		return nil, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"127.0.0.1:0", "localhost:8080", "192.0.2.1:8888", "[2001:db8::1]:9999"} {
		if _, err := d.Open(t.Context(), core.Target{Node: core.Node{Address: addr}}); err == nil {
			t.Fatal(addr)
		}
	}
}

func TestCancellationDuringHandshake(t *testing.T) {
	for _, p := range []string{proxy.SOCKS5, proxy.HTTPConnect} {
		t.Run(p, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d, err := proxy.New(p, "test.invalid:80", dialFunc(func(context.Context, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					defer cancel()
					_, _ = io.ReadFull(b, make([]byte, 1))
				}()
				return a, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			_, err = d.Open(ctx, core.Target{Node: core.Node{Address: demo.Office}})
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		})
	}
}

func TestConnectKeepsBufferedBytes(t *testing.T) {
	d, err := proxy.New(proxy.HTTPConnect, "check.test:443", dialFunc(func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			if _, err := http.ReadRequest(bufio.NewReader(b)); err != nil {
				return
			}
			_, _ = io.WriteString(b, "HTTP/1.1 200 OK\r\n\r\ngreeting")
		}()
		return a, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	s, err := d.Open(ctx, core.Target{Node: core.Node{Address: demo.Personal}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	conn, err := s.DialContext(ctx, "tcp", "ssh.test:22")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	data, err := io.ReadAll(conn)
	if err != nil || string(data) != "greeting" {
		t.Fatal(data, err)
	}
}
