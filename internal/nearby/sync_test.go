package nearby

import (
	"bufio"
	"bytes"
	"net"
	"strings"
	"testing"
)

func TestSync(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		change, accept, success bool
	}{
		{"first transfer", true, true, true},
		{"unchanged", false, true, true},
		{"failed install", true, false, false},
		{"no grant", true, true, false},
		{"forgot caller", true, true, false},
		{"forgot source", true, true, false},
		{"wrong source", true, true, false},
		{"false unchanged", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := t.TempDir(), t.TempDir()
			client, pinA, e := identity(a)
			if e != nil {
				t.Fatal(e)
			}
			server, pinB, e := identity(b)
			if e != nil {
				t.Fatal(e)
			}
			if tc.name != "forgot caller" {
				if e := remember(b, device{"receiver", "10.0.0.1:47852", pinA}); e != nil {
					t.Fatal(e)
				}
			}
			if tc.name != "forgot source" {
				if e := remember(a, device{"sender", "10.0.0.2:47852", pinB}); e != nil {
					t.Fatal(e)
				}
			}
			l, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer l.Close()
			c, e := net.Dial("tcp4", l.Addr().String())
			if e != nil {
				t.Fatal(e)
			}
			s, e := l.Accept()
			if e != nil {
				t.Fatal(e)
			}
			q := params{Op: "publish", Dir: b, Pins: []string{pinA}}
			r := params{Op: "pull", Dir: a, Pin: pinB, Digest: "prior"}
			if tc.name == "no grant" {
				q.Pins = []string{pinB}
			}
			if tc.name == "wrong source" {
				r.Pin = pinA
			}
			var in, out, confirm, received bytes.Buffer
			body := strings.Repeat("test\n", 2000)
			header := revision{Digest: "new", Size: int64(len(body))}
			if !tc.change {
				header.Size = 0
				if tc.success {
					r.Digest = header.Digest
				}
			}
			pipe{Writer: &in}.send(header)
			in.WriteString(body)
			pipe{Writer: &confirm}.send(ack{tc.accept})
			done := make(chan error, 1)
			go func() {
				defer s.Close()
				done <- (pipe{bufio.NewReader(&in), &out}).syncConn(q, s, server)
			}()
			err := (pipe{bufio.NewReader(&confirm), &received}).syncConn(r, c, client)
			c.Close()
			remoteErr := <-done
			if (err == nil) != tc.success || (remoteErr == nil) != tc.success {
				t.Fatalf("pull=%v publish=%v", err, remoteErr)
			}
			if strings.Contains(received.String(), body) != (tc.change && (tc.success || !tc.accept)) {
				t.Fatal("wrong delivery")
			}
			if tc.success && (!strings.Contains(out.String(), pinA) || !strings.Contains(out.String(), r.Digest) || !strings.Contains(received.String(), pinB)) {
				t.Fatal("missing peer or revision")
			}
			if !tc.success && tc.name != "failed install" && tc.name != "false unchanged" && out.Len() != 0 {
				t.Fatal("untrusted request reached exporter")
			}
		})
	}
}
