package desktop

import (
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"hvpn/core"
)

func TestDescriptorTransport(t *testing.T) {
	// Pass a disposable pipe, never a live interface.
	a, b, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	defer b.Close()
	dir, e := os.MkdirTemp("/tmp", "hvpn-fd-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: dir + "/t", Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	c, e := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	server, e := l.AcceptUnix()
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	if e = sendFD(server, a); e != nil {
		t.Fatal(e)
	}
	fd, e := receiveFD(c)
	if e != nil {
		t.Fatal(e)
	}
	defer fd.Close()
	_ = fd.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = io.WriteString(b, "test")
	var msg [4]byte
	if _, e = io.ReadFull(fd, msg[:]); e != nil || string(msg[:]) != "test" {
		t.Fatal(e)
	}
}
func TestOneCaptureForAllProfiles(t *testing.T) {
	a := fixture(t)
	done := make(chan struct{})
	starts, stops := 0, 0
	a.startCapture = func(*core.Core, string) (*capture, error) {
		starts++
		return &capture{name: captureName, done: done, stop: func() { stops++ }}, nil
	}
	r := request{Version: apiVersion, Action: "tun-on"}
	if a.handle(r).TUN != captureName {
		t.Fatal("capture did not start")
	}
	a.handle(request{Version: apiVersion, Action: "connect", Profile: "home"})
	waitProfiles(t, a, "idle", "connected", "connected")
	a.handle(request{Version: apiVersion, Action: "disconnect", Profile: "home"})
	if a.handle(r).TUN != captureName || starts != 1 {
		t.Fatal("replaced shared capture")
	}
	close(done)
	s := waitProfiles(t, a, "idle", "idle", "idle")
	if s.TUN != "" || s.Problem == "" || stops != 1 {
		t.Fatal("stale capture after loss")
	}
	a.startCapture = func(*core.Core, string) (*capture, error) { return nil, errDNS }
	s = a.handle(request{Version: apiVersion, Action: "connect", Profile: "home"})
	if s.TUN != "" || !strings.Contains(s.Notice, "DNS") || s.Profiles[1].State != "idle" {
		t.Fatal("connection without TUN")
	}
}
