package xray

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"hvpn/core"
)

// Re-exec the test binary as a local authenticated SOCKS peer. It can only
// forward to the loopback TLS server created by the parent test.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "run" {
		if strings.Join(os.Args[1:], " ") != "run -config stdin:" {
			os.Exit(2)
		}
		var cfg struct {
			Inbounds []struct {
				Listen   string
				Port     int
				Settings struct {
					Auth     string
					Accounts []struct{ User, Pass string }
				}
			}
			Outbounds []struct{ Protocol, TargetStrategy string }
		}
		if json.NewDecoder(os.Stdin).Decode(&cfg) != nil || len(cfg.Inbounds) != 1 || len(cfg.Outbounds) != 1 || cfg.Outbounds[0].TargetStrategy != "ForceIPv4" {
			os.Exit(3)
		}
		in := cfg.Inbounds[0]
		if in.Listen != "127.0.0.1" || in.Settings.Auth != "password" || len(in.Settings.Accounts) != 1 {
			os.Exit(4)
		}
		ln, err := net.Listen("tcp4", net.JoinHostPort(in.Listen, strconv.Itoa(in.Port)))
		if err != nil {
			os.Exit(5)
		}
		for {
			c, err := ln.Accept()
			if err != nil {
				os.Exit(6)
			}
			go peer(c, in.Settings.Accounts[0].User, in.Settings.Accounts[0].Pass)
		}
	}
	os.Exit(m.Run())
}

func peer(c net.Conn, user, pass string) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	read := func(n int) string {
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			return ""
		}
		return string(b)
	}
	if read(3) != "\x05\x01\x02" {
		return
	}
	_, _ = c.Write([]byte{5, 2})
	if read(2+len(user)+1+len(pass)) != string([]byte{1, byte(len(user))})+user+string(byte(len(pass)))+pass {
		return
	}
	_, _ = c.Write([]byte{1, 0})
	if read(8) != "\x05\x01\x00\x01\x7f\x00\x00\x01" {
		return
	}
	b := read(2)
	if len(b) != 2 {
		return
	}
	addr := fmt.Sprintf("127.0.0.1:%d", binary.BigEndian.Uint16([]byte(b)))
	next, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		return
	}
	defer next.Close()
	_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	go func() { _, _ = io.Copy(next, c); _ = next.Close() }()
	_, _ = io.Copy(c, next)
}

func sample() Outbounds {
	payload, _ := json.Marshal(map[string]any{"protocol": "vless", "tag": "main", "settings": map[string]any{"vnext": []any{map[string]any{
		"address": "node.invalid", "port": 443, "users": []any{map[string]any{"id": rand.Text(), "encryption": "none"}}}}},
		"streamSettings": map[string]any{"network": "ws", "security": "tls"}})
	return Outbounds{payload}
}

func TestXrayMissingUplink(t *testing.T) {
	d := Driver{CheckAddress: "check.invalid:443",
		Lookup:  func(core.Target) (Outbounds, error) { return sample(), nil },
		Network: func() (string, []string) { return "", nil },
	}
	if _, err := d.Probe(t.Context(), core.Target{}); err != core.ErrBinding {
		t.Fatal("missing uplink misclassified", err)
	}
}

func TestXrayLifecycle(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	d := Driver{Binary: exe, RootCAs: pool, IPMode: "ipv4", CheckAddress: srv.Listener.Addr().String(), Lookup: func(core.Target) (Outbounds, error) { return sample(), nil }}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := d.Probe(ctx, core.Target{}); err != nil {
		t.Fatal(err)
	}
	s, err := d.Open(ctx, core.Target{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Done():
	default:
		t.Fatal("child still running")
	}
}

func TestRejectUnsafeOutbound(t *testing.T) {
	for _, raw := range []string{
		"{}",
		"{\"protocol\":\"freedom\",\"settings\":{}}",
		"{\"protocol\":\"vmess\",\"settings\":{\"vnext\":[]}}",
		"{\"protocol\":\"trojan\",\"settings\":{\"servers\":[]},\"streamSettings\":{\"tlsSettings\":{\"keyFile\":\"ignored\"}}}",
	} {
		if (Outbounds{json.RawMessage(raw)}).Validate() == nil {
			t.Fatal("unsafe node accepted")
		}
	}
	var m map[string]any
	_ = json.Unmarshal(sample()[0], &m)
	m["streamSettings"] = map[string]any{"sockopt": map[string]string{"dialerProxy": "missing"}}
	raw, _ := json.Marshal(m)
	if (Outbounds{raw}).Validate() == nil {
		t.Fatal("missing chained outbound")
	}
}
