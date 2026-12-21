package nearby

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"
)

// Real TCP sockets exercise both halves of TLS, including the alert sent
// when the original saved certificate no longer matches.
func transferPair(t *testing.T, q params, dest, srcInput, dstInput string, pin string) (string, string, error, error) {
	t.Helper()
	a, _, err := identity(q.Dir)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := identity(dest)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	var so, ro bytes.Buffer
	s := pipe{bufio.NewReader(strings.NewReader(srcInput)), &so}
	r := pipe{bufio.NewReader(strings.NewReader(dstInput)), &ro}
	result := make(chan error, 1)
	go func() {
		defer server.Close()
		receiver := params{Op: "receive", Dir: dest, Name: "TV", retryFrom: q.retryFrom}
		result <- r.exchange(receiver, server, b, "10.0.0.1:47852", "", "")
	}()
	sendErr := s.exchange(q, client, a, "10.0.0.2:47852", pin, "")
	client.Close()
	recvErr := <-result
	return so.String(), ro.String(), sendErr, recvErr
}

func TestChangedKey(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	_, old, err := identity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, candidate, err := identity(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := remember(a, device{"TV", "10.0.0.2:47852", old}); err != nil {
		t.Fatal(err)
	}
	q := params{Op: "send", Dir: a, Name: "Mac", Pin: old}
	so, ro, se, re := transferPair(t, q, b, "", "", old)
	var change keyChange
	if !errors.As(se, &change) || change.pin != candidate || !errors.Is(se, mismatch) ||
		!errors.Is(re, retryPairing) || so != "" || ro != "" {
		t.Fatalf("unexpected handshake: sender %T, receiver %T (%v)", se, re, re)
	}
	q.Pin = ""
	_, _, se, re = transferPair(t, q, b, "", "", old)
	if errors.As(se, &change) || !errors.Is(se, mismatch) || errors.Is(re, retryPairing) {
		t.Fatal("QR pin mismatch must not trigger re-pairing")
	}
	for _, choice := range []string{"{}", `{"rebind":true}`} {
		var out bytes.Buffer
		p := pipe{bufio.NewReader(strings.NewReader(choice + "\n")), &out}
		err = p.offerReplacement(a, old, candidate)
		if (err == nil) != (choice != "{}") || !strings.Contains(out.String(), `"event":"keyChanged"`) ||
			strings.Contains(out.String(), candidate) || !canReplace(a, old, candidate) {
			t.Fatal("invalid replacement prompt or premature trust")
		}
	}
	q.Pin = old
	q.replacePin = old
	q.retryFrom = "10.0.0.1:47852"
	const yes = "{\"allow\":true,\"remember\":true}\n"
	const data = yes + "{\"size\":4}\ntest"
	const receive = yes + "{\"ok\":true}\n"
	for _, tc := range []struct{ name, to, send, answer string }{
		{"second key change", t.TempDir(), data, receive},
		{"no consent", b, "{\"allow\":true}\n", receive},
		{"declined", b, data, "{}\n"},
		{"invalid archive", b, data, yes + "{}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			so, ro, se, _ := transferPair(t, q, tc.to, tc.send, tc.answer, candidate)
			if se == nil || errors.As(se, &change) || !canReplace(a, old, candidate) {
				t.Fatal("failed replacement changed trust")
			}
			if tc.name != "invalid archive" && (strings.Contains(so, `"event":"send"`) || strings.Contains(ro, `"event":"data"`)) {
				t.Fatal("payload authorized before approval")
			}
		})
	}
	so, ro, se, re = transferPair(t, q, b, data, receive, candidate)
	if se != nil || re != nil || !strings.Contains(so, `"rebind":true`) || !strings.Contains(ro, `"rebind":true`) ||
		!strings.Contains(so, `"replaced":"`+old+`"`) || !strings.Contains(ro, "test") {
		t.Fatal("replacement transfer failed", se, re)
	}
	items, err := list(a)
	if err != nil || len(items) != 1 || items[0].Pin != candidate {
		t.Fatal("expected only the approved new device")
	}
	_, another, err := identity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(replacePeer(a, old, device{"TV", "10.0.0.2:47852", another}), rejected) {
		t.Fatal("finishing a second transfer must not undo revocation")
	}
	if err := remember(a, device{"Other", "10.0.0.3:47852", another}); err != nil {
		t.Fatal(err)
	}
	if !errors.Is((pipe{}).offerReplacement(a, candidate, another), mismatch) {
		t.Fatal("another trusted peer at a reused address must not replace the selected peer")
	}
}
