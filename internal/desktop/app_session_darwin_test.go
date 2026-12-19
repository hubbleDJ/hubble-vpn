package desktop

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hvpn/core"
)

// Real Unix sockets, process-lifetime pipe and controller. The fake capture
// never creates a network device or calls the installed application.
func TestApplicationOwnsRouting(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "hv-ui-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "api.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	first, second := fixture(t), fixture(t)
	var starts, releases atomic.Int32
	h := &sessionHost{start: func(ctx context.Context) *controller {
		app := first
		if starts.Add(1) > 1 {
			app = second
		}
		setup := app.startCapture
		app.startCapture = func(k *core.Core, mode string) (*capture, error) {
			link, err := setup(k, mode)
			stop := link.stop
			link.stop = func() { releases.Add(1); stop() }
			return link, err
		}
		board := newBoard(ctx, app, dir, "unused")
		board.pub = publication{State: []byte("{}"), Geo: object{"nextCheckAt": float64(time.Now().Add(time.Hour).UnixMilli())},
			prefs: preferences{Profiles: []profile{{ID: core.General, Type: "direct", AutoConnect: true}}}}
		go board.maintain()
		return app
	}}
	if err = os.Mkdir(filepath.Join(dir, ".hvpn-desktop"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = savePrivate(filepath.Join(dir, ".hvpn-desktop"), "activated.json", true); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	stopped := make(chan struct{})
	go func() { accept(ctx, listener, h.serve); close(stopped) }()
	defer func() { cancel(); <-stopped }()
	call := func(id, action string) snapshot {
		t.Helper()
		c, err := net.DialTimeout("unix", path, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		err = json.NewEncoder(c).Encode(request{AppID: id, Version: apiVersion, Action: action, Profile: "home"})
		if err != nil {
			t.Fatal(err)
		}
		var s snapshot
		if err = json.NewDecoder(c).Decode(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	owner := strings.Repeat("x", 36)
	other := strings.Repeat("y", 36)
	if call(owner, "tun-on").Service || starts.Load() != 0 {
		t.Fatal("routing without application")
	}
	for i, id := range []string{owner, other} {
		read, write := io.Pipe()
		done := make(chan error, 1)
		go func() { done <- appSession(ctx, read, path) }()
		if _, err := io.WriteString(write, id); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for call(id, "status").TUN == "" {
			if time.Now().After(deadline) {
				t.Fatal("autoconnect did not follow app launch")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if call("", "stop").Service || call(strings.Repeat("z", 36), "stop").Service || call(id, "status").TUN == "" {
			t.Fatal("foreign or stale request controlled a session")
		}
		if !call(id, "connect").Service {
			t.Fatal("active app could not control profile")
		}
		app := []*controller{first, second}[i]
		waitProfiles(t, app, "idle", "connected", "connected")
		if i == 0 {
			_ = write.Close()
		} else {
			_ = write.CloseWithError(io.ErrUnexpectedEOF)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("shutdown stalled")
		}
		if releases.Load() != int32(i+1) || call(id, "tun-on").Service || call(owner, "connect").Service {
			t.Fatal("orphaned tunnel or automatic restart without application")
		}
		if starts.Load() != int32(i+1) {
			t.Fatal("unexpected session")
		}
	}
}

func TestSessionDisconnectDuringStart(t *testing.T) {
	a := fixture(t)
	started := make(chan struct{})
	ending := make(chan struct{})
	h := &sessionHost{start: func(ctx context.Context) *controller {
		close(started)
		<-ctx.Done()
		close(ending)
		return a
	}}
	c, peer := net.Pipe()
	done := make(chan struct{})
	go func() { defer close(done); defer peer.Close(); h.serve(t.Context(), peer, func() {}) }()
	if err := json.NewEncoder(c).Encode(request{Action: "app-session", Version: apiVersion, AppID: strings.Repeat("a", 36)}); err != nil {
		t.Fatal(err)
	}
	<-started
	c.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("startup outlived application")
	}
	<-ending
	if h.id != "" || h.app != nil {
		t.Fatal("stale owner")
	}
}
