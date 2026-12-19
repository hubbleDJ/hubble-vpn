package desktop

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"hvpn/core"
	"hvpn/drivers/openvpn"
)

type probeDial func(context.Context, string, string) (net.Conn, error)

func (f probeDial) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

// Never use a real uplink, TUN, or DNS server in these checks.
func TestInternetProbe(t *testing.T) {
	for _, tc := range []struct{ cause, want error }{
		{syscall.ENETUNREACH, errUplinkLost}, {syscall.ENETDOWN, errUplinkLost},
		{core.ErrBinding, errUplinkLost}, {syscall.ECONNREFUSED, errInternet},
		{context.DeadlineExceeded, errInternet},
	} {
		var calls atomic.Int32
		d := probeDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp4" || !strings.HasSuffix(addr, ":443") {
				t.Error("unexpected probe type")
			}
			calls.Add(1)
			return nil, &net.OpError{Op: "dial", Err: tc.cause}
		})
		if got := checkInternet(t.Context(), d); got != tc.want || calls.Load() != 3 {
			t.Fatalf("got %v for %v, calls %d", got, tc.cause, calls.Load())
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if err := checkInternet(ctx, probeDial(func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})); err != errInternet {
		t.Fatal("expected timeout")
	}
}

func TestInternetProbeOneReachable(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	waiting := make(chan struct{}, 2)
	canceled := make(chan struct{}, 2)
	d := probeDial(func(ctx context.Context, _, addr string) (net.Conn, error) {
		if addr == "8.8.8.8:443" {
			for range 2 {
				select {
				case <-waiting:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return client, nil
		}
		waiting <- struct{}{}
		<-ctx.Done()
		canceled <- struct{}{}
		return nil, ctx.Err()
	})
	if err := checkInternet(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case <-canceled:
		case <-time.After(time.Second):
			t.Fatal("slow probe not canceled")
		}
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("probe wrote data or kept the socket open")
	}
}

func TestUplinkFailureTransport(t *testing.T) {
	for _, want := range []error{errUplink, errUplinkLost} {
		c, peer := net.Pipe()
		go func() { defer peer.Close(); writeFailure(peer, want) }()
		err := readReady(c)
		c.Close()
		if err != want || uplinkMessage(err) == "" {
			t.Fatalf("broker sent %v for %v", err, want)
		}
	}
	physical := true
	run := func(_ context.Context, exe string, args ...string) (string, error) {
		if exe != "/sbin/route" || !strings.HasPrefix(strings.Join(args, " "), "-n get -ifscope en0 ") {
			t.Fatal("unexpected route command")
		}
		if !physical && args[len(args)-1] == "149.112.112.112" {
			return "interface: utun98", nil
		}
		return "interface: en0", nil
	}
	if !physicalRoutes(t.Context(), run, "en0") {
		t.Fatal("healthy physical route rejected")
	}
	physical = false
	if physicalRoutes(t.Context(), run, "en0") {
		t.Fatal("missed loss of scoped route after takeover")
	}
}

func TestStartupRollback(t *testing.T) {
	for _, action := range []string{"tun-on", "connect"} {
		t.Run(action, func(t *testing.T) {
			a := fixture(t)
			start := a.startCapture
			starts, stops := 0, 0
			a.startCapture = func(k *core.Core, mode string) (*capture, error) {
				starts++
				link, err := start(k, mode)
				stop := link.stop
				link.stop = func() { stops++; stop() }
				link.probe = func() error { return errUplinkLost }
				return link, err
			}
			s := a.handle(request{Version: apiVersion, Action: action, Profile: "imported"})
			if s.TUN != "" || s.Notice != uplinkMessage(errUplinkLost) || s.Problem != s.Notice || stops != 1 {
				t.Fatal("bad capture published or not rolled back", s.Notice)
			}
			waitProfiles(t, a, "idle", "idle", "idle")
			s = a.handle(request{Version: apiVersion, Action: "connect", Profile: "home", background: true})
			if starts != 1 || s.Notice != uplinkMessage(errUplinkLost) {
				t.Fatal("queued reconnect reinstalled broken routes")
			}
			a.startCapture = start
			s = a.handle(request{Version: apiVersion, Action: "tun-on"})
			if s.TUN == "" || s.Problem != "" || s.Notice != "" {
				t.Fatal("standalone manual retry failed")
			}
		})
	}
}

func TestBrokerLossDuringStartupProbe(t *testing.T) {
	a := fixture(t)
	done := make(chan struct{})
	link := &capture{name: captureName, done: done, stop: func() {}}
	link.probe = func() error {
		link.cause = errDNSPriority
		close(done)
		return errInternet
	}
	a.startCapture = func(*core.Core, string) (*capture, error) { return link, nil }
	s := a.handle(request{Version: apiVersion, Action: "tun-on"})
	if s.TUN != "" || s.Problem != dnsMessage(errDNSPriority) {
		t.Fatal("canceled startup probe masked broker failure")
	}
}

func TestRuntimeRollback(t *testing.T) {
	a := fixture(t)
	b := newBoard(t.Context(), a, t.TempDir(), "unused")
	if err := os.Mkdir(b.dir, 0700); err != nil {
		t.Fatal(err)
	}
	general := profile{ID: core.General, Type: "direct"}
	b.pub = publication{State: []byte("{}"), Geo: object{}, prefs: preferences{Profiles: []profile{
		{ID: "home", Type: "openvpn"}, general,
	}}}
	call, run := panelClient(t, a, "")
	start := a.startCapture
	var offline atomic.Bool
	a.startCapture = func(k *core.Core, mode string) (*capture, error) {
		link, err := start(k, mode)
		link.probe = func() error {
			if offline.Load() {
				return errInternet
			}
			return nil
		}
		return link, err
	}
	run(object{"action": "connect", "profileId": "home"})
	waitProfiles(t, a, "idle", "connected", "connected")
	// The mock direct transport always rejects HTTP. One inaccessible site
	// alone cannot justify stopping the capture.
	if _, msg := b.check(t.Context(), general, "", true); msg == "" || b.currentCapture() == nil {
		t.Fatal("failed website alone removed working capture")
	}
	offline.Store(true)
	if _, msg := b.check(t.Context(), general, "", true); msg != uplinkMessage(errInternet) {
		t.Fatal("hidden physical network failure", msg)
	}
	s := waitProfiles(t, a, "idle", "idle", "idle")
	state := call("state", nil)
	runtime := state["runtime"].(object)
	home := runtime["profiles"].(object)["home"].(object)
	if s.TUN != "" || runtime["enforcementActive"] != false || home["requested"] != false || home["recovery"] != nil ||
		state["readiness"].(object)["problem"] != uplinkMessage(errInternet) {
		t.Fatal("dashboard claimed active routing or an automatic retry")
	}
	if _, msg := b.execute(t.Context(), commandData{Action: "reconnect-profile", ProfileID: "home"}, profile{}, true); msg != s.Problem {
		t.Fatal("background attempt was not paused", msg)
	}
	offline.Store(false)
	run(object{"action": "start-routing", "profileId": core.General})
	waitProfiles(t, a, "idle", "idle", "connected")
}

type unreachableNodes struct{ testDriver }

func (unreachableNodes) Probe(context.Context, core.Target) (time.Duration, error) {
	return 0, core.ErrOpen
}

func TestFailedSelectionChecksPhysicalExit(t *testing.T) {
	for _, failure := range []error{nil, errUplinkLost, errInternet} {
		a := fixture(t)
		a.runtime.OpenVPNTransport = func(d openvpn.Driver) core.Driver {
			return unreachableNodes{testDriver{d}}
		}
		if issue := a.reload(); issue != "" {
			t.Fatal(issue)
		}
		b := newBoard(t.Context(), a, t.TempDir(), "unused")
		if err := os.Mkdir(b.dir, 0700); err != nil {
			t.Fatal(err)
		}
		start := a.startCapture
		var probes atomic.Int32
		a.startCapture = func(k *core.Core, mode string) (*capture, error) {
			link, err := start(k, mode)
			link.probe = func() error {
				if probes.Add(1) == 1 {
					return nil // the initial check after installing routes succeeded
				}
				return failure
			}
			return link, err
		}
		_, msg := b.execute(t.Context(), commandData{Action: "connect", ProfileID: "home"}, profile{}, false)
		want := uplinkMessage(failure)
		if failure == nil {
			want = describe(core.ErrNoServers.Error())
		}
		if msg != want || (b.currentCapture() != nil) != (failure == nil) || probes.Load() != 2 {
			t.Fatalf("selection with uplink error %v got %q, wanted %q", failure, msg, want)
		}
	}
}

func TestRuntimeUplinkLost(t *testing.T) {
	a := fixture(t)
	done := make(chan struct{})
	link := &capture{name: captureName, done: done, stop: func() {}}
	a.startCapture = func(*core.Core, string) (*capture, error) { return link, nil }
	a.handle(request{Version: apiVersion, Action: "tun-on"})
	link.cause = errUplinkLost
	close(done)
	s := waitProfiles(t, a, "idle", "idle", "idle")
	if s.Problem != uplinkMessage(errUplinkLost) || s.TUN != "" {
		t.Fatal("broker failure did not reach dashboard")
	}
}

func TestStaleUplinkProbe(t *testing.T) {
	a := fixture(t)
	a.handle(request{Version: apiVersion, Action: "tun-on"})
	link := a.tun
	began, resume := make(chan struct{}), make(chan struct{})
	link.probe = func() error { close(began); <-resume; return errInternet }
	result := make(chan error, 1)
	go func() { result <- a.recheck(link) }()
	<-began
	a.handle(request{Version: apiVersion, Action: "stop"})
	a.handle(request{Version: apiVersion, Action: "tun-on"})
	close(resume)
	if <-result != nil {
		t.Fatal("stale error propagated")
	}
	s := waitProfiles(t, a, "idle", "idle", "connected")
	if s.Problem != "" || s.TUN == "" {
		t.Fatal("stale check tore down new capture")
	}
}
