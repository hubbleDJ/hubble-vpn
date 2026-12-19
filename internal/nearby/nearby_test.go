package nearby

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
)

func TestDestination(t *testing.T) {
	for _, input := range []string{"127.0.0.1:47852", "8.8.8.8", "169.254.169.254", "10.0.0.1:22", "example.com", "http://192.168.1.1", "hvpn:lan:1/10.0.0.2:47852/a/b"} {
		if _, _, _, err := destination(params{Target: input}); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	if ap, _, _, e := destination(params{Target: "192.168.1.5"}); e != nil || ap.Port() != port {
		t.Fatal("manual address")
	}
}

func TestTransfer(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	sender, pinA, e := identity(a)
	if e != nil {
		t.Fatal(e)
	}
	receiver, pinB, e := identity(b)
	if e != nil {
		t.Fatal(e)
	}
	if _, pin, e := identity(a); e != nil || pin != pinA {
		t.Fatal("unstable identity")
	}
	ticket := encoding.EncodeToString(make([]byte, 24))
	_, pin, token, e := destination(params{Target: qrPrefix + "10.0.0.2:47852/" + pinB + "/" + ticket})
	if e != nil || pin != pinB || token != ticket {
		t.Fatal("QR")
	}
	archive := bytes.Repeat([]byte("binary\n\x00\xff"), 64000)
	for _, tc := range []struct {
		name                   string
		pin, ticket            string
		accept, success, known bool
	}{
		{"wrong key", pinA, ticket, true, false, false},
		{"expired invitation", pinB, ticket + "A", true, false, false},
		{"refusal", pinB, ticket, false, false, false},
		{"once", pinB, ticket, true, true, false},
		{"manual", "", "", true, true, false},
		{"remembered", pinB, "", true, true, true},
		{"QR", pinB, ticket, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer l.Close()
			client, e := net.Dial("tcp4", l.Addr().String())
			if e != nil {
				t.Fatal(e)
			}
			defer client.Close()
			server, e := l.Accept()
			if e != nil {
				t.Fatal(e)
			}
			defer server.Close()
			var so, ro, si, ri bytes.Buffer
			s := pipe{bufio.NewReader(&si), &so}
			r := pipe{bufio.NewReader(&ri), &ro}
			writer := pipe{Writer: &si}
			save := tc.name != "once"
			writer.send(decision{true, save})
			writer.send(header{int64(len(archive))})
			si.Write(archive)
			writer.Writer = &ri
			writer.send(decision{tc.accept, save})
			writer.send(ack{true})
			res := make(chan error, 1)
			go func() {
				defer server.Close()
				res <- r.exchange(params{Op: "receive", Dir: b, Name: "TV"}, server, receiver, "10.0.0.1:47852", "", ticket)
			}()
			sendErr := s.exchange(params{Op: "send", Dir: a, Name: "Mac"}, client, sender, "10.0.0.2:47852", tc.pin, tc.ticket)
			client.Close()
			recvErr := <-res
			if !tc.success {
				if sendErr == nil || recvErr == nil || strings.Contains(so.String(), `"event":"send"`) || strings.Contains(ro.String(), `"event":"data"`) {
					t.Fatal("unexpected data authorization")
				}
				if _, ok := trusted(a, pinB); ok {
					t.Fatal("premature trust")
				}
				return
			}
			if sendErr != nil || recvErr != nil {
				t.Fatal(sendErr, recvErr)
			}
			from, to := pipe{Reader: bufio.NewReader(&so)}, pipe{Reader: bufio.NewReader(&ro)}
			var left, right event
			if from.read(&left) != nil || to.read(&right) != nil || left["code"] != right["code"] || len(left["code"].(string)) != 6 || left["trusted"] != tc.known || right["trusted"] != tc.known {
				t.Fatal("pairing")
			}
			if from.read(&left) != nil || left["event"] != "send" || to.read(&right) != nil || right["event"] != "data" {
				t.Fatal("expected data")
			}
			raw := make([]byte, len(archive))
			if _, err := io.ReadFull(to.Reader, raw); err != nil || !bytes.Equal(archive, raw) {
				t.Fatal("corrupted")
			}
			if to.read(&right) != nil || right["event"] != "done" || from.read(&left) != nil || left["event"] != "done" {
				t.Fatal("missing confirmation")
			}
			if _, ok := trusted(b, pinA); ok != save {
				t.Fatal("unexpected trust state")
			}
		})
	}
	var out bytes.Buffer
	p := pipe{Writer: &out}
	if e = p.run(params{Op: "forget", Dir: a, Pin: pinB}); e != nil {
		t.Fatal(e)
	}
	if items, e := list(a); e != nil || len(items) != 0 {
		t.Fatal("not forgotten")
	}
	if _, ok := trusted(b, pinA); !ok {
		t.Fatal("forget propagated to other device")
	}
}
