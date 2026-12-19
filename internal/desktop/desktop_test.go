package desktop

import (
	"context"
	"crypto/rand"
	"encoding/json"

	"io"
	"net"

	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hvpn/catalog"
	"hvpn/core"
	"hvpn/drivers/openvpn"
)

// No engine binaries or system links are used in these tests.
type testDriver struct{ openvpn.Driver }

func (d testDriver) Open(ctx context.Context, target core.Target) (core.Session, error) {
	if target.ProfileID == "imported" {
		u, p, err := d.Credentials(ctx, target)
		if err != nil || u == "" || p == "" {
			return nil, core.ErrAuth
		}
	}
	return testSession{}, ctx.Err()
}

type testSession struct{}

func (testSession) Done() <-chan struct{} { return nil }
func (testSession) Close() error          { return nil }
func (testSession) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, core.ErrBlocked
}

func fixture(t *testing.T) *controller {
	t.Helper()
	dir := t.TempDir()
	office, home := filepath.Join(dir, "office.ovpn"), filepath.Join(dir, "home.ovpn")
	if err := os.WriteFile(office, []byte("remote office.invalid\nauth-user-pass\nroute 192.0.2.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(home, []byte("remote home.invalid\nroute 192.0.2.2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a := &controller{service: true, startCapture: func(*core.Core, string) (*capture, error) {
		done := make(chan struct{})
		return &capture{name: "test", done: done, stop: func() { close(done) }}, nil
	},
		source: func() (*catalog.Catalog, error) {
			c, err := catalog.Import(office)
			if err != nil {
				return nil, err
			}
			return c.WithProfile("home", home, nil)
		}, runtime: catalog.Runtime{Credentials: auth, Direct: testSession{},
			OpenVPNTransport: func(d openvpn.Driver) core.Driver { return testDriver{d} }}}
	if problem := a.reload(); problem != "" {
		t.Fatal(problem)
	}
	t.Cleanup(a.close)
	return a
}
func waitProfiles(t *testing.T, a *controller, states ...string) snapshot {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s := a.handle(request{Version: apiVersion, Action: "status"})
		ok := true
		for i, state := range states {
			if s.Profiles[i].State != state {
				ok = false
			}
		}
		if ok {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatal("unexpected session state")
		}
		time.Sleep(time.Millisecond)
	}
}
func TestDesktopMultipleProfiles(t *testing.T) {
	a := fixture(t)
	s := waitProfiles(t, a, "idle", "idle", "idle")
	if !s.Profiles[0].NeedsLogin || s.Profiles[1].NeedsLogin || s.TUN != "" {
		t.Fatal("wrong preview")
	}
	secret := rand.Text()
	a.handle(request{Version: apiVersion, Action: "connect", Profile: "imported"})
	waitProfiles(t, a, "failed", "idle", "connected")
	a.handle(request{Version: apiVersion, Action: "connect", Profile: "imported", Login: secret, Pass: secret})
	a.handle(request{Version: apiVersion, Action: "connect", Profile: "home"})
	s = waitProfiles(t, a, "connected", "connected")
	raw, err := json.Marshal(s)
	if err != nil || strings.Contains(string(raw), secret) {
		t.Fatal("unsafe snapshot")
	}
	if a.handle(request{Version: apiVersion, Action: "reload"}).Notice == "" {
		t.Fatal("replaced active sessions")
	}
	for host, name := range map[string]string{"192.0.2.1": "office", "192.0.2.2": "home", "other.invalid": "Общий · напрямую"} {
		if a.handle(request{Version: apiVersion, Action: "route", Host: host}).Route != name {
			t.Fatal("incorrect route")
		}
	}
	a.handle(request{Version: apiVersion, Action: "disconnect", Profile: "imported"})
	waitProfiles(t, a, "idle", "connected")
	a.handle(request{Version: apiVersion, Action: "stop"})
	waitProfiles(t, a, "idle", "idle", "idle")
}
func TestDesktopGuards(t *testing.T) {
	a := fixture(t)
	start := a.startCapture
	a.startCapture = func(*core.Core, string) (*capture, error) { return nil, errConflict }
	for _, action := range []string{"tun-on", "connect", "reconnect"} {
		s := a.handle(request{Version: apiVersion, Action: action, Profile: "home"})
		if s.Notice == "" || s.TUN != "" || s.Profiles[1].State != "idle" {
			t.Fatal("conflict ignored")
		}
	}
	a.startCapture = start
	if a.handle(request{Action: "connect", Profile: "home"}).Notice == "" {
		t.Fatal("wrong API version accepted")
	}
	a.service = false
	if a.handle(request{Version: apiVersion, Action: "tun-on"}).TUN != "" {
		t.Fatal("preview was not passive")
	}
	a.service = true
	a.source = func() (*catalog.Catalog, error) { return nil, catalog.ErrFormat }
	s := a.handle(request{Version: apiVersion, Action: "reload"})
	if !s.Loaded || s.Notice == "" || len(s.Profiles) != 3 {
		t.Fatal("lost previous snapshot on reload failure")
	}
}

func TestBrokerRejectsUnknownWorker(t *testing.T) {
	b := &broker{secret: rand.Text()}
	l, r := net.Pipe()
	defer l.Close()
	_ = l.SetDeadline(time.Now().Add(time.Second))
	accepted := make(chan bool, 1)
	go b.serve(t.Context(), r, func() { accepted <- true })
	if _, err := io.WriteString(l, rand.Text()); err != nil {
		t.Fatal(err)
	}
	var status [1]byte
	if _, err := l.Read(status[:]); err != io.EOF {
		t.Fatal("broker did not reject request")
	}
	select {
	case <-accepted:
		t.Fatal("unknown worker authenticated")
	default:
	}
}

type echoDialer struct{}

func (echoDialer) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	if (network != "tcp" && network != "udp") || addr != "echo.invalid:443" {
		return nil, core.ErrBlocked
	}
	a, b := net.Pipe()
	go func() { defer b.Close(); _ = b.SetDeadline(time.Now().Add(2 * time.Second)); _, _ = io.Copy(b, b) }()
	return a, nil
}
