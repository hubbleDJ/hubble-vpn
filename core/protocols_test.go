package core_test

import (
	"context"
	"errors"
	"hvpn/core"
	"testing"
)

func TestProtocolPolicyAllSelectionPaths(t *testing.T) {
	for _, fast := range []bool{false, true} {
		p := profile("same")
		p.ProtocolPolicy = "only:vless"
		p.Nodes = []core.Node{{ID: "denied", Protocol: "test", Family: "trojan", Priority: 999}, {ID: "one", Protocol: "test", Family: "vless"}, {ID: "too", Protocol: "test", Family: "tuic5", Archive: true}}
		q := p
		q.ID = "other"
		q.ProtocolPolicy = "priority:tuic5,trojan;vless"
		c := create(t, core.Config{Profiles: []core.Profile{p, q}}, fakeDriver{})
		checks := core.CandidateChecks{Verify: func(_ context.Context, n core.Node, _ core.Dialer) bool { return true }}
		for _, spec := range []core.Profile{p, q} {
			if err := c.Select(t.Context(), spec.ID, core.Selection{SavedNode: "denied", FirstReady: fast, Candidates: checks}); err != nil {
				t.Fatal(err)
			}
		}
		st := status(t, c, p.ID)
		other := status(t, c, q.ID)
		if st.NodeID != "one" || other.NodeID != "denied" {
			t.Fatal("wrong family")
		}
		if err := c.ReplaceChecked(t.Context(), p.ID, st.SessionID, "denied", 0, nil); err == nil {
			t.Fatal("manual override")
		}
		checks.Verify = func(_ context.Context, n core.Node, _ core.Dialer) bool { return n.ID == "one" }
		if err := c.Failover(t.Context(), q.ID, other.SessionID, checks); err != nil || status(t, c, q.ID).NodeID != "one" {
			t.Fatal("second tier", err)
		}
		if status(t, c, p.ID).SessionID != st.SessionID {
			t.Fatal("unrelated profile disconnected")
		}
		p.ProtocolPolicy = "only:hy2"
		if err := c.Apply(core.Config{Profiles: []core.Profile{p, q}}, map[string]core.Driver{"test": fakeDriver{}}); err != nil {
			t.Fatal(err)
		}
		if err := c.Restore(t.Context(), p.ID, "one"); !errors.Is(err, core.ErrPolicy) {
			t.Fatal("restored forbidden node", err)
		}
	}
}
