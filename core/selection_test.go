package core_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"hvpn/core"
)

func TestSelection(t *testing.T) {
	for _, tc := range []struct {
		name        string
		saved, want string
		high, low   time.Duration
		failOpen    string
		wantErr     error
		probes      int32
	}{
		{name: "highest signed priority", high: 50, low: 1, want: "high", probes: 2},
		{name: "at threshold", high: 100, low: 2, want: "high", probes: 2},
		{name: "within threshold preferred", high: 101, low: 90, want: "low", probes: 2},
		{name: "fast archive beats slow primary", high: 500, low: 110, want: "spare", probes: 3},
		{name: "archive only when unavailable", want: "spare", probes: 3},
		{name: "opening failed use next", high: 1, low: 2, failOpen: "high", want: "low", probes: 2},
		{name: "restore before probing", saved: "low", want: "low"},
		{name: "restore failed", high: 10, low: 20, saved: "low", failOpen: "low", want: "high", probes: 1},
		{name: "disabled restore ignored", saved: "off", high: 10, want: "high", probes: 2},
		{name: "auth stops retries", high: 10, low: 20, failOpen: "auth", wantErr: core.ErrAuth, probes: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := profile("x")
			x.Nodes = []core.Node{
				{ID: "off", Protocol: "test", Priority: 100, Disabled: true},
				{ID: "spare", Protocol: "test", Priority: 200, Archive: true},
				{ID: "low", Protocol: "test", Priority: -8},
				{ID: "high", Protocol: "test", Priority: -2},
			}
			var probes, opens atomic.Int32
			driver := fakeDriver{
				probe: func(_ context.Context, x core.Target) (time.Duration, error) {
					probes.Add(1)
					if x.Node.Disabled {
						t.Error("disabled node probed")
					}
					ms := map[string]time.Duration{"spare": 1, "high": tc.high, "low": tc.low}[x.Node.ID]
					if ms == 0 {
						return 0, core.ErrNoServers
					}
					return ms * time.Millisecond, nil
				},
				open: func(_ context.Context, x core.Target) (core.Session, error) {
					opens.Add(1)
					if tc.failOpen == "auth" {
						return nil, core.ErrAuth
					}
					if x.Node.ID == tc.failOpen {
						return nil, core.ErrOpen
					}
					return &fakeSession{}, nil
				},
			}
			c := create(t, core.Config{Profiles: []core.Profile{x}, MaxLatency: 100 * time.Millisecond}, driver)
			failed := c.Start(t.Context(), map[string]string{"x": tc.saved})
			if failed["x"] != tc.wantErr || probes.Load() != tc.probes {
				t.Fatalf("failures=%v probes=%d", failed, probes.Load())
			}
			s := status(t, c, "x")
			if tc.wantErr != nil {
				if opens.Load() != 1 || s.State != core.Failed {
					t.Fatal("retried auth", s)
				}
				return
			}
			if s.NodeID != tc.want || s.Archive != (tc.want == "spare") || s.Measured != (tc.probes > 0) {
				t.Fatal(s)
			}
			if err := c.Disconnect("x"); err != nil {
				t.Fatal(err)
			}
			if c.LastSuccessful()["x"] != tc.want {
				t.Fatal("lost saved node")
			}
		})
	}
}

func TestProbeBindingFailure(t *testing.T) {
	d := fakeDriver{probe: func(context.Context, core.Target) (time.Duration, error) {
		return 0, core.ErrBinding
	}}
	c := create(t, core.Config{Profiles: []core.Profile{profile("x")}}, d)
	if err := c.Connect(t.Context(), "x"); err != core.ErrBinding || status(t, c, "x").LastError != core.ErrBinding.Error() {
		t.Fatal("lost interface failure during server selection", err)
	}
}

func TestProbeLimitSharedAcrossProfiles(t *testing.T) {
	entered := make(chan struct{}, 8)
	resume := make(chan struct{})
	var active, peak atomic.Int32
	d := fakeDriver{probe: func(ctx context.Context, _ core.Target) (time.Duration, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old; old = peak.Load() {
			if peak.CompareAndSwap(old, n) {
				break
			}
		}
		entered <- struct{}{}
		select {
		case <-resume:
			return time.Millisecond, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}}
	x, y := profile("x"), profile("y")
	x.Nodes = append(x.Nodes, core.Node{ID: "two", Protocol: "test"})
	y.Nodes = x.Nodes
	c := create(t, core.Config{Profiles: []core.Profile{x, y}, ParallelProbes: 2}, d)
	result := make(chan map[string]error, 1)
	go func() { result <- c.Start(t.Context(), nil) }()
	receive(t, entered)
	receive(t, entered)
	close(resume)
	if failed := receive(t, result); len(failed) > 0 || peak.Load() != 2 {
		t.Fatal(failed, peak.Load())
	}
}

func TestTimeoutDoesNotStallArchive(t *testing.T) {
	x := profile("x")
	x.Nodes = append(x.Nodes, core.Node{ID: "backup", Protocol: "test", Archive: true})
	c := create(t, core.Config{Profiles: []core.Profile{x}, ProbeTimeout: 10 * time.Millisecond}, fakeDriver{
		probe: func(ctx context.Context, x core.Target) (time.Duration, error) {
			if x.Node.Archive {
				return time.Millisecond, nil
			}
			<-ctx.Done()
			return 0, ctx.Err()
		}})
	if err := c.Connect(t.Context(), "x"); err != nil || !status(t, c, "x").Archive {
		t.Fatal(err)
	}
}

func TestLibraryProbeDoesNotBindAndSharesMeasurement(t *testing.T) {
	n := core.Node{ID: "one", Protocol: "test", SharedProbe: true}
	var calls atomic.Int32
	driver := fakeDriver{probe: func(_ context.Context, target core.Target) (time.Duration, error) {
		calls.Add(1)
		return time.Millisecond * 29, nil
	}}
	cfg := core.Config{Profiles: []core.Profile{{ID: "existing", Nodes: []core.Node{n}}}}
	k := create(t, cfg, driver)
	if _, err := k.ProbeSource(t.Context(), n, driver); err != nil {
		t.Fatal(err)
	}
	if dt, err := k.ProbeNode(t.Context(), "existing", n.ID); err != nil || dt != 29*time.Millisecond || calls.Load() != 1 {
		t.Fatal("duplicate profile measurement", err, calls.Load())
	}
	n.ID = "detached"
	if _, err := k.ProbeSource(t.Context(), n, driver); err != nil {
		t.Fatal(err)
	}
	if _, err := k.ProbeNode(t.Context(), "existing", n.ID); err != core.ErrUnknown {
		t.Fatal("library node entered profile")
	}
	if st := status(t, k, "existing"); st.SessionID != 0 || st.NodeID != "" {
		t.Fatal("probe created a session")
	}
}
