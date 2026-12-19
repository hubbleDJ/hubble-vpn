package core_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hvpn/core"
)

type fakeDriver struct {
	probe func(context.Context, core.Target) (time.Duration, error)
	open  func(context.Context, core.Target) (core.Session, error)
}

func (d fakeDriver) Probe(ctx context.Context, t core.Target) (time.Duration, error) {
	if d.probe != nil {
		return d.probe(ctx, t)
	}
	return 10 * time.Millisecond, nil
}
func (d fakeDriver) Open(ctx context.Context, t core.Target) (core.Session, error) {
	if d.open != nil {
		return d.open(ctx, t)
	}
	return &fakeSession{}, nil
}

type fakeSession struct {
	done   chan struct{}
	closes atomic.Int32
	dial   func(context.Context, string, string) (net.Conn, error)
}

func (s *fakeSession) Done() <-chan struct{} { return s.done }
func (s *fakeSession) Close() error          { s.closes.Add(1); return nil }
func (s *fakeSession) DialContext(ctx context.Context, n, a string) (net.Conn, error) {
	if s.dial == nil {
		return nil, core.ErrNetwork
	}
	return s.dial(ctx, n, a)
}

func profile(id string) core.Profile {
	return core.Profile{ID: id, AutoConnect: true, Nodes: []core.Node{{ID: "one", Protocol: "test"}},
		Rules: []core.Rule{{Action: core.Via, Match: core.DomainSuffix, Value: id + ".test"}}}
}

func create(t *testing.T, cfg core.Config, d core.Driver) *core.Core {
	t.Helper()
	c, err := core.New(cfg, map[string]core.Driver{"test": d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
	return c
}

func status(t *testing.T, c *core.Core, id string) core.Status {
	t.Helper()
	s, err := c.Status(id)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("operation stalled")
	}
	var zero T
	return zero
}

func TestOverlappingSameProtocolAndCancellation(t *testing.T) {
	entered := make(chan string, 2)
	resume := make(chan struct{})
	driver := fakeDriver{open: func(ctx context.Context, x core.Target) (core.Session, error) {
		entered <- x.ProfileID
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-resume:
			return &fakeSession{}, nil
		}
	}}
	c := create(t, core.Config{Profiles: []core.Profile{profile("office"), profile("home")}}, driver)
	completed := make(chan map[string]error, 1)
	go func() { completed <- c.Start(t.Context(), nil) }()
	if receive(t, entered) == receive(t, entered) {
		t.Fatal("profiles not opened separately")
	}
	if err := c.Connect(t.Context(), "home"); err != core.ErrBusy {
		t.Fatal(err)
	}
	if err := c.Disconnect("office"); err != nil {
		t.Fatal(err)
	}
	if status(t, c, "home").State != core.Connecting {
		t.Fatal("cancel leaked across profiles")
	}
	close(resume)
	failed := receive(t, completed)
	if len(failed) != 1 || failed["office"] != context.Canceled {
		t.Fatal(failed)
	}
	if status(t, c, "home").State != core.Connected || status(t, c, "office").State != core.Idle {
		t.Fatal("incorrect state")
	}
}

func TestLateCompletionDoesNotReplaceNewSession(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	old := &fakeSession{}
	fresh := &fakeSession{}
	driver := fakeDriver{open: func(ctx context.Context, x core.Target) (core.Session, error) {
		if x.Attempt == 1 {
			close(entered)
			<-release // simulate late native callback after cancellation
			return old, nil
		}
		return fresh, nil
	}}
	c := create(t, core.Config{Profiles: []core.Profile{profile("x")}}, driver)
	defer unblock()
	first := make(chan error, 1)
	go func() { first <- c.Connect(t.Context(), "x") }()
	receive(t, entered)
	if err := c.Disconnect("x"); err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(t.Context(), "x"); err != nil {
		t.Fatal(err)
	}
	s := status(t, c, "x")
	unblock()
	if err := receive(t, first); err != context.Canceled {
		t.Fatal(err)
	}
	if old.closes.Load() != 1 || fresh.closes.Load() != 0 || status(t, c, "x") != s {
		t.Fatal("stale open won")
	}
}

func TestReconnectAndFailureIsolation(t *testing.T) {
	original := &fakeSession{done: make(chan struct{})}
	replacement := &fakeSession{done: make(chan struct{})}
	var n atomic.Int32
	driver := fakeDriver{open: func(ctx context.Context, x core.Target) (core.Session, error) {
		if x.ProfileID == "other" {
			return &fakeSession{}, nil
		}
		switch n.Add(1) {
		case 1:
			return original, nil
		case 2:
			return nil, fmt.Errorf("private message: %w", core.ErrAuth)
		default:
			return replacement, nil
		}
	}}
	c := create(t, core.Config{Profiles: []core.Profile{profile("x"), profile("other")}}, driver)
	if failed := c.Start(t.Context(), nil); len(failed) > 0 {
		t.Fatal(failed)
	}
	x, other := status(t, c, "x"), status(t, c, "other")
	if x.SessionID == other.SessionID {
		t.Fatal("shared identifier")
	}
	if err := c.Reconnect(t.Context(), "x"); err != core.ErrAuth {
		t.Fatal(err)
	}
	s := status(t, c, "x")
	if s.State != core.Connected || s.SessionID != x.SessionID || s.LastError != core.ErrAuth.Error() || original.closes.Load() != 0 {
		t.Fatal("failed replacement lost current session or exposed driver detail", s)
	}
	if err := c.Reconnect(t.Context(), "x"); err != nil {
		t.Fatal(err)
	}
	close(original.done)
	s = status(t, c, "x")
	if original.closes.Load() != 1 || s.SessionID == x.SessionID || s.LastError != "" {
		t.Fatal("bad replacement", s)
	}
	close(replacement.done)
	deadline := time.Now().Add(2 * time.Second)
	for status(t, c, "x").State != core.Failed && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if status(t, c, "x").LastError != core.ErrLost.Error() || status(t, c, "other") != other {
		t.Fatal("lost unrelated session")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if replacement.closes.Load() != 1 {
		t.Fatal("incorrect session cleanup")
	}
}

func TestShutdownCancelsAndDrains(t *testing.T) {
	entered := make(chan struct{})
	d := fakeDriver{probe: func(ctx context.Context, _ core.Target) (time.Duration, error) {
		close(entered)
		<-ctx.Done()
		return 0, ctx.Err()
	}}
	c := create(t, core.Config{Profiles: []core.Profile{profile("x")}}, d)
	finished := make(chan error, 1)
	go func() { finished <- c.Connect(t.Context(), "x") }()
	receive(t, entered)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := receive(t, finished); err != context.Canceled {
		t.Fatal(err)
	}
	if err := c.Connect(t.Context(), "x"); err != core.ErrClosed {
		t.Fatal(err)
	}
	if _, err := c.Route("x.test"); err != core.ErrClosed {
		t.Fatal(err)
	}
}

func TestConcurrentControlAndRouting(t *testing.T) {
	c := create(t, core.Config{Profiles: []core.Profile{profile("home"), profile("office")}}, fakeDriver{})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := []string{"office", "home"}[i%2]
			for j := range 30 {
				var err error
				switch (i + j) % 5 {
				case 0:
					err = c.Connect(t.Context(), id)
				case 1:
					err = c.Disconnect(id)
				case 2:
					err = c.Reconnect(t.Context(), id)
				case 3:
					_, err = c.Route(id + ".test")
				case 4:
					_, err = c.Status(id)
				}
				if err != nil && !errors.Is(err, core.ErrBusy) && !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
}

func TestUnsupportedDriverIsLocalToProfile(t *testing.T) {
	x := profile("x")
	x.Nodes[0].Protocol = "unavailable"
	c := create(t, core.Config{Profiles: []core.Profile{x, profile("y")}}, fakeDriver{})
	failed := c.Start(t.Context(), nil)
	if len(failed) != 1 || failed["x"] != core.ErrProtocol || status(t, c, "y").State != core.Connected {
		t.Fatal(failed)
	}
}

func TestOldSessionLostWhileReplacementStarts(t *testing.T) {
	old := &fakeSession{done: make(chan struct{})}
	fresh := &fakeSession{}
	entered, next := make(chan struct{}), make(chan struct{})
	var attempts atomic.Int32
	c := create(t, core.Config{Profiles: []core.Profile{profile("office")}}, fakeDriver{
		open: func(ctx context.Context, target core.Target) (core.Session, error) {
			if attempts.Add(1) == 1 {
				return old, nil
			}
			close(entered)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-next:
				return fresh, nil
			}
		},
	})
	if err := c.Connect(t.Context(), "office"); err != nil {
		t.Fatal(err)
	}
	first := status(t, c, "office")
	result := make(chan error, 1)
	go func() { result <- c.Reconnect(t.Context(), "office") }()
	receive(t, entered)
	s := status(t, c, "office")
	if s.State != core.Reconnecting || s.SessionID != first.SessionID {
		t.Fatal(s)
	}
	close(old.done)
	deadline := time.Now().Add(2 * time.Second)
	for old.closes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if old.closes.Load() != 1 {
		t.Fatal("dead transport remained published")
	}
	close(next)
	if err := receive(t, result); err != nil {
		t.Fatal(err)
	}
	s = status(t, c, "office")
	if s.State != core.Connected || s.SessionID == first.SessionID || s.LastError != "" || fresh.closes.Load() != 0 {
		t.Fatal(s)
	}
}

type adminSession struct{ *fakeSession }

func (adminSession) DirectEndpoint() string { return "ssh.example:2222" }

func TestAdminConnectionSkipsEarlierTunnel(t *testing.T) {
	first, admin := profile("first"), profile("admin")
	first.Rules = []core.Rule{{Action: core.Via, Match: core.All}}
	d := fakeDriver{open: func(_ context.Context, t core.Target) (core.Session, error) {
		if t.ProfileID == "admin" {
			return adminSession{&fakeSession{}}, nil
		}
		return &fakeSession{}, nil
	}}
	direct := &fakeSession{dial: func(context.Context, string, string) (net.Conn, error) { return nil, core.ErrDestination }}
	cfg := core.Config{Profiles: []core.Profile{first, admin}}
	c, err := core.New(cfg, map[string]core.Driver{"test": d}, direct)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, id := range []string{"first", "admin"} {
		if err = c.Connect(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	check := func(network, addr, name string, want error) {
		t.Helper()
		if _, err := c.DialWithName(t.Context(), network, addr, name); !errors.Is(err, want) {
			t.Fatal(network, addr, err)
		}
	}
	check("tcp", "SSH.EXAMPLE:2222", "", core.ErrDestination)
	check("tcp", "ssh.example:443", "", core.ErrNetwork)
	check("udp", "ssh.example:2222", "", core.ErrNetwork)
	check("tcp", "192.0.2.1:2222", "ssh.example", core.ErrNetwork)
	cfg.Profiles[0].Rules = append(first.Rules, core.Rule{Action: core.Block, Match: core.Domain, Value: "ssh.example"})
	if err = c.Apply(cfg, map[string]core.Driver{"test": d}); err != nil {
		t.Fatal(err)
	}
	check("tcp", "ssh.example:2222", "", core.ErrBlocked)
}
