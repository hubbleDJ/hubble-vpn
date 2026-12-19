package core_test

import (
	"context"
	"errors"
	"testing"

	"hvpn/core"
)

func TestPreferredServiceRankingAndHealthyReview(t *testing.T) {
	p := profile("p")
	p.Nodes = append(p.Nodes, core.Node{ID: "second", Protocol: "test"})
	c := create(t, core.Config{Profiles: []core.Profile{p}, ParallelProbes: 2}, fakeDriver{})
	checks := core.CandidateChecks{
		Verify: func(_ context.Context, _ core.Node, _ core.Dialer) bool { return true },
		Preference: func(n core.Node) int {
			if n.ID == "second" {
				return 1
			}
			return 0
		}, MaxPreference: 1,
	}
	if err := c.Select(t.Context(), p.ID, core.Selection{Candidates: checks}); err != nil {
		t.Fatal(err)
	}
	st := status(t, c, p.ID)
	if st.NodeID != "second" {
		t.Fatal(st)
	}
	if err := c.ReplaceRanked(t.Context(), p.ID, st.SessionID, []string{"one"}, 0, checks); !errors.Is(err, core.ErrAccess) {
		t.Fatal("downgrade", err)
	}
	if err := c.Failover(t.Context(), p.ID, st.SessionID, checks); err != nil {
		t.Fatal(err)
	}
	if got := status(t, c, p.ID); got.NodeID != "one" {
		t.Fatal("preference blocked recovery", got)
	}
}
