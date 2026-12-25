package core_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"hvpn/core"
)

func TestFailoverTakesFirstVerifiedAlternative(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := profile("x")
		p.Nodes = append(p.Nodes,
			core.Node{ID: "disabled", Protocol: "test", Disabled: true},
			core.Node{ID: "stalled", Protocol: "test"},
			core.Node{ID: "denied", Protocol: "test"},
			core.Node{ID: "backup", Protocol: "test", Archive: true})
		live := &fakeSession{}
		c := create(t, core.Config{Profiles: []core.Profile{p}, ParallelProbes: 2}, fakeDriver{open: func(ctx context.Context, n core.Target) (core.Session, error) {
			switch n.Node.ID {
			case "one":
				return live, nil
			case "disabled":
				t.Error("disabled candidate opened")
			case "stalled":
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return &fakeSession{}, nil
		}})
		if err := c.Restore(t.Context(), p.ID, "one"); err != nil {
			t.Fatal(err)
		}
		before := status(t, c, p.ID)
		checks := core.CandidateChecks{Verify: func(_ context.Context, n core.Node, _ core.Dialer) bool {
			if live.closes.Load() != 0 {
				t.Error("original session closed before verification")
			}
			return n.ID != "denied"
		}}
		at := time.Now()
		if err := c.Failover(t.Context(), p.ID, before.SessionID, checks); err != nil {
			t.Fatal(err)
		}
		after := status(t, c, p.ID)
		if after.NodeID != "backup" || time.Since(at) > 2*time.Second || live.closes.Load() != 1 || after.FirstReady {
			t.Fatal("failover waited for the latency sweep or accepted a bad candidate", after, time.Since(at))
		}
		if err := c.Failover(t.Context(), p.ID, before.SessionID, checks); !errors.Is(err, core.ErrLost) {
			t.Fatal("stale recovery", err)
		}
	})
}

func TestFailoverSingleNodeAndStop(t *testing.T) {
	p := profile("x")
	c := create(t, core.Config{Profiles: []core.Profile{p}}, fakeDriver{})
	if err := c.Connect(t.Context(), p.ID); err != nil {
		t.Fatal(err)
	}
	before := status(t, c, p.ID)
	checks := core.CandidateChecks{Verify: func(context.Context, core.Node, core.Dialer) bool { return true }}
	if err := c.Failover(t.Context(), p.ID, before.SessionID, checks); err != nil {
		t.Fatal(err)
	}
	after := status(t, c, p.ID)
	if after.SessionID == before.SessionID || after.NodeID != "one" {
		t.Fatal("did not reopen the only node")
	}
	entered, done := make(chan struct{}), make(chan error, 1)
	checks.Verify = func(ctx context.Context, _ core.Node, _ core.Dialer) bool { close(entered); <-ctx.Done(); return false }
	go func() { done <- c.Failover(t.Context(), p.ID, after.SessionID, checks) }()
	receive(t, entered)
	if err := c.Disconnect(p.ID); err != nil {
		t.Fatal(err)
	}
	if err := receive(t, done); !errors.Is(err, context.Canceled) || status(t, c, p.ID).State != core.Idle {
		t.Fatal("late recovery after stop", err)
	}
}

func TestRecoveryResumesLongPool(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := profile("x")
		for _, id := range []string{"two", "three", "four", "five", "six", "seven", "eight", "nine", "tail"} {
			p.Nodes = append(p.Nodes, core.Node{ID: id, Protocol: "test"})
		}
		c := create(t, core.Config{Profiles: []core.Profile{p}, ParallelProbes: 1, ProbeTimeout: 6 * time.Second, BlockOnFailure: true}, fakeDriver{open: func(ctx context.Context, target core.Target) (core.Session, error) {
			if target.Node.ID == "tail" {
				return &fakeSession{}, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}})
		opts := core.Selection{FirstReady: true, Candidates: core.CandidateChecks{Verify: func(context.Context, core.Node, core.Dialer) bool { return true }}}
		if err := c.Select(t.Context(), p.ID, opts); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		opts.RetryFailed = true
		if err := c.Select(t.Context(), p.ID, opts); err != nil || status(t, c, p.ID).NodeID != "tail" {
			t.Fatal("never reached working tail server", err)
		}
	})
}

func TestConfirmedFailureCannotWinLatencyReview(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x, y := profile("x"), profile("y")
		x.Nodes = append(x.Nodes, core.Node{ID: "two", Protocol: "test"})
		cfg := core.Config{Profiles: []core.Profile{x, y}, BlockOnFailure: true}
		c := create(t, cfg, fakeDriver{})
		if err := c.Restore(t.Context(), "x", "one"); err != nil {
			t.Fatal(err)
		}
		st, _ := c.Status("x")
		if !c.ConfirmAccessFailure("x", st.SessionID) {
			t.Fatal("not confirmed")
		}
		if path, _ := c.Route("x.test"); path.Action != core.Block {
			t.Fatal("still routed", path)
		}
		if err := c.Connect(t.Context(), "y"); err != nil {
			t.Fatal("quarantine escaped profile", err)
		}
		if err := c.Apply(cfg, map[string]core.Driver{"test": fakeDriver{}}); err != nil {
			t.Fatal(err)
		}
		allow := core.CandidateChecks{Verify: func(context.Context, core.Node, core.Dialer) bool { return true }}
		if err := c.Failover(t.Context(), "x", st.SessionID, allow); err != nil {
			t.Fatal(err)
		}
		if c.ConfirmAccessFailure("x", st.SessionID) {
			t.Fatal("stale confirmation")
		}
		active, _ := c.Status("x")
		if active.NodeID != "two" {
			t.Fatal(active)
		}
		try := func(checks core.CandidateChecks) error {
			return c.ReplaceRanked(t.Context(), "x", active.SessionID, []string{"one"}, 0, checks)
		}
		time.Sleep(14 * time.Minute)
		if try(allow) == nil {
			t.Fatal("returned before quarantine expired")
		}
		time.Sleep(time.Minute)
		if try(core.CandidateChecks{}) == nil {
			t.Fatal("returned without verification")
		}
		if try(core.CandidateChecks{Verify: func(context.Context, core.Node, core.Dialer) bool { return false }}) == nil {
			t.Fatal("returned despite failed verification")
		}
		if err := try(allow); err != nil {
			t.Fatal(err)
		}
		if path, _ := c.Route("x.test"); path.Action != core.Via {
			t.Fatal(path)
		}
	})
}

func TestQuarantineDoesNotStopAutomaticRetryUnderProtocolPolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := profile("x")
		p.ProtocolPolicy = "only:vless"
		p.Nodes = []core.Node{
			{ID: "one", Protocol: "test", Family: "vless"},
			{ID: "other", Protocol: "test", Family: "trojan"},
		}
		c := create(t, core.Config{Profiles: []core.Profile{p}, BlockOnFailure: true}, fakeDriver{})
		if err := c.Restore(t.Context(), p.ID, "one"); err != nil {
			t.Fatal(err)
		}
		st := status(t, c, p.ID)
		c.ConfirmAccessFailure(p.ID, st.SessionID)
		c.FailSession(p.ID, st.SessionID)
		retry := core.Selection{RetryFailed: true, FirstReady: true, Candidates: core.CandidateChecks{
			Verify: func(_ context.Context, n core.Node, _ core.Dialer) bool { return n.ID == "one" },
		}}
		if err := c.Select(t.Context(), p.ID, retry); !errors.Is(err, core.ErrAccess) {
			t.Fatal("expected a retryable failure", err)
		}
		if st := status(t, c, p.ID); st.State != core.Failed || st.LastError != core.ErrAccess.Error() {
			t.Fatal(st)
		}
		time.Sleep(15 * time.Minute)
		if err := c.Select(t.Context(), p.ID, retry); err != nil {
			t.Fatal(err)
		}
	})
}

func TestHoldRoutesDuringNetworkRestoration(t *testing.T) {
	c := create(t, core.Config{BlockOnFailure: true, Profiles: []core.Profile{profile("x"), profile("y")}}, fakeDriver{})
	c.HoldRoutes([]string{"x"})
	for host, want := range map[string]core.Action{"x.test": core.Block, "y.test": core.Direct} {
		if r, _ := c.Route(host); r.Action != want {
			t.Fatal(host, r)
		}
	}
	if err := c.Connect(t.Context(), "x"); err != nil {
		t.Fatal(err)
	}
	if r, _ := c.Route("x.test"); r.Action != core.Via {
		t.Fatal(r)
	}
	c.HoldRoutes([]string{"y"})
	if err := c.Disconnect("y"); err != nil {
		t.Fatal(err)
	}
	if r, _ := c.Route("y.test"); r.Action != core.Direct {
		t.Fatal(r)
	}
}
