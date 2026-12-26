package core_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"hvpn/core"
)

func TestFirstReadyDoesNotWaitForRankingOrSlowHint(t *testing.T) {
	p := profile("x")
	p.Nodes = []core.Node{{ID: "old", Protocol: "test", Priority: 9}, {ID: "disabled", Protocol: "test", Disabled: true}, {ID: "ok", Protocol: "test"}, {ID: "reserve", Protocol: "test", Archive: true}}
	entered, cancelled := make(chan struct{}), make(chan struct{})
	winner := &timedSession{ms: 1200}
	driver := fakeDriver{
		probe: func(context.Context, core.Target) (time.Duration, error) {
			t.Error("unnecessary scan")
			return 0, core.ErrOpen
		},
		open: func(ctx context.Context, n core.Target) (core.Session, error) {
			switch n.Node.ID {
			case "old":
				close(entered)
				<-ctx.Done()
				close(cancelled)
				return nil, ctx.Err()
			case "ok":
				return winner, nil
			}
			t.Error("speculated on disabled or archived server")
			return nil, core.ErrOpen
		}}
	c := create(t, core.Config{Profiles: []core.Profile{p}, ParallelProbes: 2, MaxLatency: 800 * time.Millisecond}, driver)
	ready, checked := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- c.Select(t.Context(), "x", core.Selection{SavedNode: "old", FirstReady: true,
			Progress: func(s core.SelectionProgress) {
				if s.Stage == "access" {
					close(ready)
				}
			},
			Candidates: core.CandidateChecks{Verify: func(ctx context.Context, n core.Node, d core.Dialer) bool {
				select {
				case <-checked:
					return d == winner
				case <-ctx.Done():
					return false
				}
			}}})
	}()
	receive(t, entered)
	receive(t, ready)
	if st := status(t, c, "x"); st.SessionID != 0 || st.Progress.Stage != "access" || st.Progress.Total != 3 {
		t.Fatal(st)
	}
	close(checked)
	if err := receive(t, done); err != nil {
		t.Fatal(err)
	}
	receive(t, cancelled)
	if st := status(t, c, "x"); st.NodeID != "ok" || !st.FirstReady || st.Latency != 1200*time.Millisecond || st.Progress.Stage != "" {
		t.Fatal(st)
	}
}

func TestFirstReadyAccessAndDiagnostics(t *testing.T) {
	p := profile("x")
	p.Nodes = []core.Node{{ID: "error", Protocol: "test"}, {ID: "denied", Protocol: "test"}, {ID: "ok", Protocol: "test", Archive: true}}
	denied := &fakeSession{}
	d := fakeDriver{open: func(ctx context.Context, n core.Target) (core.Session, error) {
		if n.Node.ID == "error" {
			return nil, errors.New("private driver text")
		}
		if n.Node.ID == "denied" {
			return denied, nil
		}
		return &fakeSession{}, nil
	}}
	c := create(t, core.Config{Profiles: []core.Profile{p}, ParallelProbes: 1}, d)
	var failures []error
	err := c.Select(t.Context(), p.ID, core.Selection{FirstReady: true, Candidates: core.CandidateChecks{
		Verify:   func(ctx context.Context, n core.Node, d core.Dialer) bool { return n.ID == "ok" },
		Rejected: func(n core.Node, e error) { failures = append(failures, e) },
	}})
	if err != nil || denied.closes.Load() != 1 || len(failures) != 2 || failures[0] != core.ErrOpen || failures[1] != core.ErrAccess || !status(t, c, p.ID).Archive {
		t.Fatal(err, failures)
	}
}

func TestSharedMeasurementNeverSharesSessionOrAccess(t *testing.T) {
	for _, share := range []bool{false, true} {
		first, second := profile("a"), profile("b")
		first.Nodes[0].SharedProbe, second.Nodes[0].SharedProbe = share, share
		cfg := core.Config{Profiles: []core.Profile{first, second}}
		var count, opens atomic.Int32
		d := fakeDriver{probe: func(context.Context, core.Target) (time.Duration, error) { count.Add(1); return time.Millisecond, nil },
			open: func(context.Context, core.Target) (core.Session, error) { opens.Add(1); return &fakeSession{}, nil }}
		c := create(t, cfg, d)
		for _, id := range []string{"a", "b"} {
			err := c.Select(t.Context(), id, core.Selection{FirstReady: true, Candidates: core.CandidateChecks{
				Verify: func(context.Context, core.Node, core.Dialer) bool { return id == "b" },
			}})
			if id == "a" && err != core.ErrAccess || id == "b" && err != nil {
				t.Fatal(err)
			}
		}
		if opens.Load() != 2 || count.Load() != 0 {
			t.Fatal("wrong number of sessions or probes", opens.Load(), count.Load())
		}
		before := count.Load()
		for _, id := range []string{"a", "b"} {
			if _, err := c.ProbeNode(t.Context(), id, "one"); err != nil {
				t.Fatal(err)
			}
		}
		want := int32(2)
		if share {
			want = 1
		}
		if count.Load()-before != want {
			t.Fatal("crossed profile or stale ping", count.Load(), before)
		}
		before = count.Load()
		if err := c.Apply(cfg, map[string]core.Driver{"test": d}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.ProbeNode(t.Context(), "a", "one"); err != nil || count.Load() == before {
			t.Fatal("sample survived reload", err)
		}
	}
}

func TestSharedProbeKeepsOtherWaitersAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := profile("a"), profile("b")
		a.Nodes[0].SharedProbe, b.Nodes[0].SharedProbe = true, true
		entered, release := make(chan struct{}, 2), make(chan struct{})
		var calls atomic.Int32
		c := create(t, core.Config{Profiles: []core.Profile{a, b}}, fakeDriver{probe: func(ctx context.Context, _ core.Target) (time.Duration, error) {
			calls.Add(1)
			entered <- struct{}{}
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-release:
				return time.Millisecond, nil
			}
		}})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first, second := make(chan error, 1), make(chan error, 1)
		go func() { _, err := c.ProbeNode(ctx, "a", "one"); first <- err }()
		receive(t, entered)
		go func() { _, err := c.ProbeNode(t.Context(), "b", "one"); second <- err }()
		synctest.Wait()
		cancel()
		if err := receive(t, first); err != context.Canceled {
			t.Fatal(err)
		}
		close(release)
		if err := receive(t, second); err != nil || calls.Load() != 1 {
			t.Fatal(err, calls.Load())
		}
	})
}

func TestFirstReadySharesFailedTransportOnly(t *testing.T) {
	a, b := profile("a"), profile("b")
	a.Nodes[0].SharedProbe, b.Nodes[0].SharedProbe = true, true
	var calls atomic.Int32
	c := create(t, core.Config{Profiles: []core.Profile{a, b}}, fakeDriver{open: func(ctx context.Context, target core.Target) (core.Session, error) {
		calls.Add(1)
		return nil, core.ErrTLS
	}})
	for _, id := range []string{"a", "b"} {
		err := c.Select(t.Context(), id, core.Selection{FirstReady: true, SavedNode: "one",
			Candidates: core.CandidateChecks{Verify: func(context.Context, core.Node, core.Dialer) bool { t.Error("verified failed transport"); return true }}})
		if err != core.ErrTLS {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
}
func TestFirstReadyDoesNotStarveReserve(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := profile("x")
		p.Nodes = append(p.Nodes, core.Node{ID: "archive", Protocol: "test", Archive: true})
		c := create(t, core.Config{Profiles: []core.Profile{p}, ParallelProbes: 2}, fakeDriver{open: func(context.Context, core.Target) (core.Session, error) { return &fakeSession{}, nil }})
		at := time.Now()
		err := c.Select(t.Context(), "x", core.Selection{FirstReady: true, Candidates: core.CandidateChecks{Verify: func(ctx context.Context, n core.Node, _ core.Dialer) bool {
			if n.Archive {
				return true
			}
			<-ctx.Done()
			return false
		}}})
		if err != nil || time.Since(at) != 12*time.Second || !status(t, c, "x").Archive {
			t.Fatal(err, time.Since(at))
		}
	})
}

func TestFirstReadyAttemptDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := profile("x")
		for _, id := range []string{"two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"} {
			p.Nodes = append(p.Nodes, core.Node{ID: id, Protocol: "test"})
		}
		c := create(t, core.Config{Profiles: []core.Profile{p}, ParallelProbes: 1, BlockOnFailure: true}, fakeDriver{open: func(ctx context.Context, _ core.Target) (core.Session, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}})
		at := time.Now()
		err := c.Select(t.Context(), "x", core.Selection{FirstReady: true, Candidates: core.CandidateChecks{Verify: func(context.Context, core.Node, core.Dialer) bool { return true }}})
		if err != context.DeadlineExceeded || time.Since(at) != 45*time.Second || status(t, c, "x").State != core.Failed {
			t.Fatal(err, time.Since(at))
		}
		if route, err := c.Route("x.test"); err != nil || route.Action != core.Block {
			t.Fatal(route, err)
		}
	})
}

func TestCancelledStartupDoesNotRejectSharedNodeInOtherProfile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := profile("a"), profile("b")
		a.Nodes[0].SharedProbe, b.Nodes[0].SharedProbe = true, true
		var calls atomic.Int32
		c := create(t, core.Config{Profiles: []core.Profile{a, b}}, fakeDriver{open: func(ctx context.Context, target core.Target) (core.Session, error) {
			calls.Add(1)
			if target.ProfileID == "a" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return &timedSession{ms: 60}, nil
		}})
		opts := core.Selection{FirstReady: true, Candidates: core.CandidateChecks{Verify: func(context.Context, core.Node, core.Dialer) bool { return true }}}
		first, second := make(chan error, 1), make(chan error, 1)
		go func() { first <- c.Select(t.Context(), "a", opts) }()
		synctest.Wait()
		go func() { second <- c.Select(t.Context(), "b", opts) }()
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("second profile started a redundant handshake")
		}
		if err := c.Disconnect("a"); err != nil {
			t.Fatal(err)
		}
		if err := receive(t, first); err != context.Canceled {
			t.Fatal(err)
		}
		if err := receive(t, second); err != nil || status(t, c, "b").State != core.Connected || calls.Load() != 2 {
			t.Fatal(err, calls.Load())
		}
	})
}

func TestTimeoutPreservesAccessRejections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := profile("x")
		p.Nodes = []core.Node{{ID: "blocked", Protocol: "test"}, {ID: "slow", Protocol: "test"}}
		c := create(t, core.Config{Profiles: []core.Profile{p}, ParallelProbes: 2, OpenTimeout: time.Minute, BlockOnFailure: true},
			fakeDriver{open: func(context.Context, core.Target) (core.Session, error) { return &fakeSession{}, nil }})
		opts := core.Selection{FirstReady: true, Candidates: core.CandidateChecks{Verify: func(ctx context.Context, n core.Node, _ core.Dialer) bool {
			if n.ID == "slow" {
				<-ctx.Done()
			}
			return false
		}}}
		err := c.Select(t.Context(), p.ID, opts)
		if st := status(t, c, p.ID); err != context.DeadlineExceeded || st.State != core.Failed || st.AccessRejected != 1 {
			t.Fatal(err, st)
		}
		opts.Candidates.Verify = func(context.Context, core.Node, core.Dialer) bool { return true }
		if err := c.Select(t.Context(), p.ID, opts); err != nil || status(t, c, p.ID).AccessRejected != 0 {
			t.Fatal("stale rejection count", err)
		}
	})
}
