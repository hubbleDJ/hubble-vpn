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
