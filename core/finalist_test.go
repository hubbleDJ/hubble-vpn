package core_test

import (
	"context"
	"testing"
	"time"

	"hvpn/core"
)

type timedSession struct {
	fakeSession
	ms int
}

func (s *timedSession) OpeningLatency() time.Duration {
	return time.Duration(s.ms) * time.Millisecond
}

func TestOpeningLatencyCanVetoSelection(t *testing.T) {
	for _, hint := range []string{"", "old"} {
		x := profile("x")
		x.Nodes = []core.Node{{ID: "old", Protocol: "test", Priority: 9}, {ID: "ok", Protocol: "test", Priority: -1}}
		old, healthy := &timedSession{ms: 2486}, &timedSession{ms: 469}
		driver := fakeDriver{open: func(_ context.Context, n core.Target) (core.Session, error) {
			if n.Node.ID == "old" {
				return old, nil
			}
			return healthy, nil
		}}
		c := create(t, core.Config{Profiles: []core.Profile{x}, MaxLatency: 500 * time.Millisecond}, driver)
		checked := 0
		err := c.Select(t.Context(), "x", core.Selection{SavedNode: hint, Check: func(_ context.Context, d core.Dialer) bool {
			checked++
			return d == healthy
		}})
		st := status(t, c, "x")
		if err != nil || st.NodeID != "ok" || st.Latency != 469*time.Millisecond || checked != 1 || old.closes.Load() != 1 {
			t.Fatal(hint, st, checked, err)
		}
		before := st.SessionID
		err = c.ReplaceChecked(t.Context(), "x", before, "old", 500*time.Millisecond, nil)
		if err != core.ErrLatency || status(t, c, "x").SessionID != before || healthy.closes.Load() != 0 {
			t.Fatal("slow replacement published", err)
		}
	}
}

func TestCheckedReplacementIsNotPublishedEarly(t *testing.T) {
	x := profile("x")
	x.Nodes = append(x.Nodes, core.Node{ID: "two", Protocol: "test"})
	old, next := &fakeSession{}, &fakeSession{}
	c := create(t, core.Config{Profiles: []core.Profile{x}}, fakeDriver{open: func(_ context.Context, n core.Target) (core.Session, error) {
		if n.Node.ID == "one" {
			return old, nil
		}
		return next, nil
	}})
	if err := c.Restore(t.Context(), "x", "one"); err != nil {
		t.Fatal(err)
	}
	before := status(t, c, "x")
	err := c.ReplaceChecked(t.Context(), "x", before.SessionID, "two", 0, func(_ context.Context, d core.Dialer) bool {
		during := status(t, c, "x")
		if d != next || during.SessionID != before.SessionID || during.State != core.Reconnecting || old.closes.Load() != 0 || c.LastSuccessful()["x"] != "one" {
			t.Fatal(during)
		}
		return false
	})
	if err != core.ErrAccess || status(t, c, "x") != before || old.closes.Load() != 0 || next.closes.Load() != 1 {
		t.Fatal("failed verification released the wrong session", err)
	}
}

func TestSlowFallbackOnlyAfterArchive(t *testing.T) {
	x := profile("x")
	x.Nodes = []core.Node{{ID: "slow", Protocol: "test"}, {ID: "archive", Protocol: "test", Archive: true}}
	d := fakeDriver{probe: func(_ context.Context, n core.Target) (time.Duration, error) {
		if n.Node.Archive {
			return 0, core.ErrNoServers
		}
		return time.Second, nil
	}}
	c := create(t, core.Config{Profiles: []core.Profile{x}}, d)
	if err := c.Connect(t.Context(), "x"); err != nil || status(t, c, "x").NodeID != "slow" {
		t.Fatal(err)
	}
}

func TestParallelFinalistsRespectRankAndCancelLosers(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		p := profile("x")
		p.Nodes = nil
		sessions := map[string]*fakeSession{}
		for i, id := range []string{"best", "next", "stall", "later"} {
			p.Nodes = append(p.Nodes, core.Node{ID: id, Protocol: "test", Priority: -i})
			sessions[id] = &fakeSession{}
		}
		entered := make(chan string, 4)
		ready := make(chan struct{})
		release := make(chan struct{})
		checked := core.CandidateChecks{Verify: func(ctx context.Context, n core.Node, d core.Dialer) bool {
			if d != sessions[n.ID] {
				t.Error("crossed candidate dialers")
			}
			entered <- n.ID
			switch n.ID {
			case "best":
				select {
				case <-release:
					return true
				case <-ctx.Done():
					return false
				}
			case "next":
				close(ready)
				return true
			case "stall":
				<-ctx.Done()
				return false
			default:
				t.Error("started next group early")
				return false
			}
		}}
		c := create(t, core.Config{Profiles: []core.Profile{p}, ParallelProbes: 3}, fakeDriver{open: func(_ context.Context, t core.Target) (core.Session, error) {
			return sessions[t.Node.ID], nil
		}})
		done := make(chan error, 1)
		go func() { done <- c.Select(t.Context(), "x", core.Selection{Candidates: checked}) }()
		for range 3 {
			receive(t, entered)
		}
		receive(t, ready)
		if st := status(t, c, "x"); st.State != core.Connecting || st.SessionID != 0 {
			t.Fatal("lower-ranked session published early", st)
		}
		if cancel {
			if err := c.Disconnect("x"); err != nil {
				t.Fatal(err)
			}
		} else {
			close(release)
		}
		err := receive(t, done)
		st := status(t, c, "x")
		if cancel && (err != context.Canceled || st.State != core.Idle) || !cancel && (err != nil || st.NodeID != "best") {
			t.Fatal(cancel, err, st)
		}
		for id, s := range sessions {
			want := int32(1)
			if id == st.NodeID || id == "later" {
				want = 0
			}
			if s.closes.Load() != want {
				t.Fatal(id, s.closes.Load(), want)
			}
		}
	}
}
