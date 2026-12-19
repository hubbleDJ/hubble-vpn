package nearby

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestDiscoveryFilters(t *testing.T) {
	directory := t.TempDir()
	_, caller, err := identity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, target, err := identity(directory)
	if err != nil {
		t.Fatal(err)
	}
	origin := netip.MustParseAddrPort("192.168.10.17:50000")
	remote := netip.MustParseAddr("192.168.10.31")
	a, b := lookup{origin.Addr(), syncPort, caller}, lookup{remote, syncPort, target}
	q := a.question(origin, target)
	pins := []string{caller}
	if b.answer(q, origin, directory, pins, syncPort) != nil {
		t.Fatal("unpaired peer received a response")
	}
	if err := remember(directory, device{"Phone", "192.168.10.2:47852", caller}); err != nil {
		t.Fatal(err)
	}
	reply := b.answer(q, origin, directory, pins, syncPort)
	if next, valid := a.candidate(q, reply, remote, target); !valid || next != netip.AddrPortFrom(remote, syncPort) {
		t.Fatal("not found")
	}
	for _, id := range []string{caller, target, "Phone", origin.String(), remote.String()} {
		if bytes.Contains(q, []byte(id)) || bytes.Contains(reply, []byte(id)) {
			t.Fatal("stable ID in discovery frame")
		}
	}
	for _, bad := range [][]byte{nil, q[:len(q)-1], append(q, 0), a.question(origin, caller)} {
		if b.answer(bad, origin, directory, pins, syncPort) != nil {
			t.Fatal("bad request accepted")
		}
	}
	if b.answer(q, origin, directory, nil, syncPort) != nil ||
		b.answer(q, netip.MustParseAddrPort("192.168.10.33:50000"), directory, pins, syncPort) != nil ||
		(lookup{remote, port, target}).answer(q, origin, directory, pins, port) != nil {
		t.Fatal("wrong grant, endpoint or service")
	}
	if _, ok := a.candidate(a.question(origin, target), reply, remote, target); ok {
		t.Fatal("replayed reply")
	}
	if _, ok := a.candidate(q, reply, origin.Addr(), target); ok {
		t.Fatal("redirected reply")
	}
	for _, bad := range [][]byte{nil, reply[:len(reply)-1], append(reply, 0), b.answer(q, origin, directory, pins, port)} {
		if _, ok := a.candidate(q, bad, remote, target); ok {
			t.Fatal("bad reply accepted")
		}
	}
	if addr := refreshAddress(directory, caller, origin.Addr()); addr != "192.168.10.17:47852" {
		t.Fatal("wrong cached address")
	}
	if d, _ := trusted(directory, caller); d.Name != "Phone" || d.Address != "192.168.10.17:47852" {
		t.Fatal("lost label or address")
	}
	if err := (pipe{Writer: io.Discard}).run(params{Dir: directory, Pin: caller, Op: "forget"}); err != nil {
		t.Fatal(err)
	}
	if b.answer(q, origin, directory, pins, syncPort) != nil {
		t.Fatal("forgotten peer received a reply")
	}
	refreshAddress(directory, caller, remote)
	if _, ok := trusted(directory, caller); ok {
		t.Fatal("refresh restored a forgotten peer")
	}
}

// Opt in to a real one-hop multicast query. Only these temporary identities
// and two local ephemeral TCP listeners are used, never a user's catalog.
func TestFindMovedPeer(t *testing.T) {
	if os.Getenv("HVPN_TEST_LAN") != "1" {
		t.Skip("requires a multicast-capable local network")
	}
	local, err := localAddress(os.Getenv("HVPN_TEST_LOCAL"))
	if err != nil {
		t.Fatal(err)
	}
	a, b := t.TempDir(), t.TempDir()
	client, pinA, err := identity(a)
	if err != nil {
		t.Fatal(err)
	}
	server, pinB, err := identity(b)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := identity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct{ dir, pin string }{{a, pinB}, {b, pinA}} {
		if err := remember(v.dir, device{"Peer", "192.168.234.56:47852", v.pin}); err != nil {
			t.Fatal(err)
		}
	}
	listen := func() *net.TCPListener {
		l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: local.AsSlice()})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		l.SetDeadline(time.Now().Add(8 * time.Second))
		return l
	}
	old, current := listen(), listen()
	serve := func(l *net.TCPListener, cert tls.Certificate) <-chan error {
		done := make(chan error, 1)
		go func() {
			c, e := l.Accept()
			if e != nil {
				done <- e
				return
			}
			defer c.Close()
			var buf bytes.Buffer
			(pipe{Writer: &buf}).send(revision{Digest: "same"})
			done <- (pipe{bufio.NewReader(&buf), io.Discard}).syncConn(params{Op: "publish", Dir: b, Pins: []string{pinA}}, c, cert)
		}()
		return done
	}
	wrong, correct := serve(old, other), serve(current, server)
	now := current.Addr().(*net.TCPAddr).AddrPort()
	stop := (lookup{local, now.Port(), pinB}).respond(b, []string{pinA}, now.Port())
	defer stop()
	var output bytes.Buffer
	attempts := 0
	err = (lookup{local, now.Port(), pinA}).connect(a, pinB, old.Addr().(*net.TCPAddr).AddrPort(), func(c net.Conn, addr netip.AddrPort) error {
		attempts++
		if attempts == 2 {
			d, _ := trusted(a, pinB)
			if d.Address != "192.168.234.56:47852" || output.Len() != 0 || addr != now {
				t.Fatal("failed TLS changed state")
			}
		}
		return (pipe{Writer: &output}).syncConn(params{Op: "pull", Dir: a, Pin: pinB, Digest: "same"}, c, client)
	})
	if err != nil {
		t.Fatalf("rediscovery failed after %d attempts: %v", attempts, err)
	}
	if attempts != 2 || <-wrong == nil || <-correct != nil || !bytes.Contains(output.Bytes(), []byte(`"event":"done"`)) {
		t.Fatal("wrong handshake or transfer")
	}
	for dir, pin := range map[string]string{a: pinB, b: pinA} {
		if d, _ := trusted(dir, pin); d.Address != netip.AddrPortFrom(local, port).String() {
			t.Fatal("cache not refreshed on both ends")
		}
	}
}
