package desktop

import (
	"testing"
	"time"

	"hvpn/core"
)

func TestAutomaticHealthCheckReplacesFailedSession(t *testing.T) {
	b, p, d := selectionBoard(t, 185, true)
	k, before := b.status(p.ID)
	original := d.sessions["live"]
	// A site fails even though the transport has a good latency.
	if _, msg := b.execute(t.Context(), commandData{Action: "ping-profile", ProfileID: p.ID}, p, true); msg != "" {
		t.Fatal(msg)
	}
	_, after := b.status(p.ID)
	if after.State != core.Connected || after.SessionID == before.SessionID || after.NodeID == "live" || after.NodeID == "partial" || after.Archive {
		t.Fatal("expected a verified alternative", after)
	}
	if !original.closed.Load() || d.sessions[after.NodeID].hits.Load() != 3 {
		t.Fatal("did not verify all sites or retire old session")
	}
	if _, ok := b.probes["x:low"]; ok {
		t.Fatal("waited for an unrelated latency sweep")
	}
	if !b.recoverUnhealthy(t.Context(), k, before) {
		t.Fatal("accepted a stale check")
	}
	if _, s := b.status(p.ID); s.SessionID != after.SessionID {
		t.Fatal("stale check replaced a newer session")
	}
}

func TestAutomaticHealthCheckOutageAndRecovery(t *testing.T) {
	b, p, d := selectionBoard(t, 100, true)
	for id := range d.delay {
		d.partial[id] = true
	}
	_, before := b.status(p.ID)
	cmd := commandData{Action: "ping-profile", ProfileID: p.ID}
	// An application outage with a healthy transport waits for the scheduled check.
	{
		b.measured[p.ID] = time.Now()
		b.execute(t.Context(), cmd, p, true)
		if _, st := b.status(p.ID); st.SessionID != before.SessionID || d.sessions["live"] == nil {
			t.Fatal("lost the original route with no verified alternative")
		}
		if b.measured[p.ID].IsZero() || b.retryDelay[p.ID] != 0 || !b.retry[p.ID].IsZero() {
			t.Fatal("outage caused a retry storm", b.retryDelay[p.ID])
		}
	}
	d.partial["best"] = false
	b.execute(t.Context(), cmd, p, true)
	if _, st := b.status(p.ID); st.NodeID != "best" || !b.retry[p.ID].IsZero() || b.retryDelay[p.ID] != 0 {
		t.Fatal("did not recover", st)
	}
	b.scheduleRetry(p, 0)
	if err := b.a.kernel.Disconnect(p.ID); err != nil {
		t.Fatal(err)
	}
	b.remember(p.ID, "engine_lost")
	if !b.retry[p.ID].IsZero() {
		t.Fatal("old retry time delays recovery of a new loss")
	}
}
