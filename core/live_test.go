package core_test

import (
	"context"
	"errors"
	"hvpn/core"
	"testing"
	"time"
)

func TestApplyPreservesConnectedProfilesAndRejectsLateSwitch(t *testing.T) {
	a, b := profile("a"), profile("b")
	b.Rules = a.Rules
	a.Nodes = append(a.Nodes, core.Node{ID: "two", Protocol: "test"})
	cfg := core.Config{Profiles: []core.Profile{a, b}}
	d := fakeDriver{}
	c := create(t, cfg, d)
	ctx := context.Background()
	if len(c.Start(ctx, nil)) > 0 {
		t.Fatal("startup")
	}
	before := status(t, c, "a")
	drivers := map[string]core.Driver{"test": d}
	if err := c.Apply(core.Config{Profiles: []core.Profile{b, a}}, drivers); err != nil {
		t.Fatal(err)
	}
	if r, _ := c.Route("a.test"); r.ProfileID != "b" || before.SessionID != status(t, c, "a").SessionID {
		t.Fatal("order or sessions")
	}
	if err := c.Apply(core.Config{Profiles: []core.Profile{a, a}}, drivers); err == nil {
		t.Fatal("duplicate profile")
	}
	if r, _ := c.Route("a.test"); r.ProfileID != "b" {
		t.Fatal("invalid update published")
	}
	if ms, err := c.ProbeNode(ctx, "a", "two"); err != nil || ms != 10*time.Millisecond {
		t.Fatal("probe")
	}
	if err := c.Replace(ctx, "a", before.SessionID, "two"); err != nil {
		t.Fatal(err)
	}
	if err := c.Replace(ctx, "a", before.SessionID, "one"); !errors.Is(err, core.ErrLost) {
		t.Fatal("stale switch accepted")
	}
	if _, err := c.DialProfile(ctx, "a", before.SessionID, "tcp", "test.invalid:80"); !errors.Is(err, core.ErrLost) {
		t.Fatal("stale check")
	}
	if err := c.Apply(core.Config{Profiles: []core.Profile{a}}, drivers); err != nil {
		t.Fatal(err)
	}
	if r, _ := c.Route("a.test"); r.ProfileID != "a" {
		t.Fatal("removal")
	}
}

func TestUpdateDuringProbe(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	d := fakeDriver{probe: func(context.Context, core.Target) (time.Duration, error) {
		close(started)
		<-finish
		return time.Millisecond, nil
	}}
	cfg := core.Config{Profiles: []core.Profile{profile("a")}}
	c := create(t, cfg, d)
	done := make(chan error, 1)
	go func() { done <- c.Connect(context.Background(), "a") }()
	<-started
	cfg.ParallelProbes = 4
	err := c.Apply(cfg, map[string]core.Driver{"test": fakeDriver{}})
	close(finish)
	if err != nil || <-done != nil || status(t, c, "a").State != core.Connected {
		t.Fatal("attempt was lost")
	}
}

func TestSelectionAndProbesShareLiveLimit(t *testing.T) {
	cfg := core.Config{Profiles: []core.Profile{profile("x"), profile("y")}, ParallelProbes: 2}
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	d := fakeDriver{probe: func(ctx context.Context, _ core.Target) (time.Duration, error) {
		entered <- struct{}{}
		select {
		case <-release:
			return time.Millisecond, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}}
	c := create(t, cfg, d)
	resize := func(limit int) {
		t.Helper()
		cfg.ParallelProbes = limit
		if err := c.Apply(cfg, map[string]core.Driver{"test": d}); err != nil || c.ParallelProbes() != limit {
			t.Fatal("limit update failed", err, c.ParallelProbes())
		}
	}
	done := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := c.ProbeNode(t.Context(), "x", "one")
			done <- err
		}()
		receive(t, entered)
	}
	resize(1)
	// Both old probes still hold slots. Cancelling a queued saved candidate
	// must not release someone else's slot or leave a stale waiter.
	verified := make(chan struct{}, 2)
	opts := core.Selection{SavedNode: "one", Candidates: core.CandidateChecks{
		Verify: func(context.Context, core.Node, core.Dialer) bool { verified <- struct{}{}; return true },
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := c.Select(ctx, "y", opts); err != context.DeadlineExceeded || len(verified) != 0 {
		t.Fatal("selection bypassed in-flight probes", err)
	}
	connected := make(chan error, 1)
	go func() { connected <- c.Select(t.Context(), "y", opts) }()
	resize(3)
	if err := receive(t, connected); err != nil || len(verified) != 1 {
		t.Fatal("waiting candidate could not use new capacity", err)
	}
	before := status(t, c, "y")
	resize(1)
	close(release)
	for range 2 {
		if err := receive(t, done); err != nil {
			t.Fatal(err)
		}
	}
	ctx2, cancel2 := context.WithTimeout(t.Context(), time.Second)
	defer cancel2()
	if _, err := c.ProbeNode(ctx2, "x", "one"); err != nil || status(t, c, "y").SessionID != before.SessionID {
		t.Fatal("slot leaked or working session changed", err)
	}
}

func TestFailedReplaceDoesNotMaskLiveSessionLoss(t *testing.T) {
	p := profile("x")
	p.Nodes = append(p.Nodes, core.Node{ID: "other", Protocol: "test"})
	live := &fakeSession{done: make(chan struct{})}
	started, finish := make(chan struct{}), make(chan struct{})
	d := fakeDriver{open: func(ctx context.Context, target core.Target) (core.Session, error) {
		if target.Node.ID == "one" {
			return live, nil
		}
		close(started)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-finish:
			return nil, core.ErrOpen
		}
	}}
	c := create(t, core.Config{Profiles: []core.Profile{p}}, d)
	ctx := t.Context()
	if err := c.Restore(ctx, "x", "one"); err != nil {
		t.Fatal(err)
	}
	session := status(t, c, "x").SessionID
	result := make(chan error, 1)
	go func() { result <- c.Replace(ctx, "x", session, "other") }()
	receive(t, started)
	close(live.done)
	deadline := time.Now().Add(2 * time.Second)
	for live.closes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(finish)
	if err := receive(t, result); !errors.Is(err, core.ErrOpen) {
		t.Fatal(err)
	}
	if s := status(t, c, "x"); s.State != core.Failed || s.LastError != core.ErrLost.Error() || s.SessionID != 0 {
		t.Fatal("candidate failure masked session loss", s)
	}
}

func TestDisabledActiveNodeRespectsBlockOnFailure(t *testing.T) {
	for _, block := range []bool{true, false} {
		p := profile("a")
		cfg := core.Config{Profiles: []core.Profile{p}, BlockOnFailure: block}
		d := fakeDriver{}
		c := create(t, cfg, d)
		if err := c.Connect(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
		cfg.Profiles[0].Nodes[0].Disabled = true
		if err := c.Apply(cfg, map[string]core.Driver{"test": d}); err != nil {
			t.Fatal(err)
		}
		route, err := c.Route("a.test")
		if err != nil || (route.Action == core.Block) != block {
			t.Fatal(route, err)
		}
		if err := c.Disconnect("a"); err != nil {
			t.Fatal(err)
		}
		if route, err = c.Route("a.test"); err != nil || route.Action != core.Direct {
			t.Fatal(route, err)
		}
	}
}

func TestRankingDeadlineLeavesTimeToOpen(t *testing.T) {
	p := profile("a")
	p.Nodes = append(p.Nodes, core.Node{ID: "slow", Protocol: "test"})
	d := fakeDriver{probe: func(ctx context.Context, target core.Target) (time.Duration, error) {
		if target.Node.ID == "slow" {
			<-ctx.Done()
			return 0, ctx.Err()
		}
		return time.Millisecond, nil
	}}
	c := create(t, core.Config{Profiles: []core.Profile{p}, RankTimeout: 100 * time.Millisecond}, d)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := c.Connect(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if status(t, c, "a").NodeID != "one" {
		t.Fatal("lost successful measurement")
	}
}
