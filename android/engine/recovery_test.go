package main

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"hvpn/core"
)

// The existing paritySession fails a live dial; Open controls whether a fresh
// connection can be established. The monitor itself runs on its real ticker.
type recoveryDriver struct {
	parityDriver
	unavailable atomic.Bool
	attempts    atomic.Int32
}

func (d *recoveryDriver) Open(ctx context.Context, target core.Target) (core.Session, error) {
	d.attempts.Add(1)
	if d.unavailable.Load() {
		return nil, core.ErrOpen
	}
	return d.parityDriver.Open(ctx, target)
}

func recoveryFixture(t *testing.T) (*monitor, *core.Core, *recoveryDriver, core.Profile, *driver) {
	t.Helper()
	p := core.Profile{ID: "test", Rules: []core.Rule{{Action: core.Via, Match: core.All}}, Nodes: []core.Node{
		{ID: "old", Protocol: "proxy", Priority: 10},
		{ID: "off", Protocol: "proxy", Disabled: true},
		{ID: "backup", Protocol: "proxy", Archive: true},
	}}
	other := core.Profile{ID: "other", Nodes: []core.Node{{ID: "other", Protocol: "proxy"}}}
	d := &recoveryDriver{parityDriver: parityDriver{"old": time.Millisecond, "backup": 2 * time.Millisecond, "other": time.Millisecond}}
	c, err := core.New(core.Config{Profiles: []core.Profile{p, other}, BlockOnFailure: true}, map[string]core.Driver{"proxy": d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	for _, spec := range []core.Profile{p, other} {
		if err := c.Restore(t.Context(), spec.ID, spec.Nodes[0].ID); err != nil {
			t.Fatal(err)
		}
	}
	m := &monitor{samples: map[string]sample{}}
	transport := &driver{nodes: map[string]descriptor{"old": {}, "backup": {}}, check: "check.invalid:443"}
	return m, c, d, p, transport
}

func advanceMonitor() {
	time.Sleep(2 * time.Second)
	synctest.Wait()
}

func TestMonitorRecoversOnFirstFailedProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, c, d, p, transport := recoveryFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		before, _ := c.Status("other")
		go m.watch(ctx, c, transport, p, settings{DisableIPCheck: true, PingIntervalSeconds: 2}, nil)
		synctest.Wait()
		advanceMonitor()
		st, _ := c.Status(p.ID)
		if st.State != core.Connected || st.NodeID != "backup" || d.attempts.Load() != 3 {
			t.Fatal(st, d.attempts.Load())
		}
		if after, _ := c.Status("other"); after.SessionID != before.SessionID {
			t.Fatal("unrelated connection changed")
		}
	})
}

func TestMonitorRetriesBlockedProfileAndHonorsStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, c, d, p, transport := recoveryFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		st, _ := c.Status(p.ID)
		c.FailSession(p.ID, st.SessionID)
		d.unavailable.Store(true)
		go m.watch(ctx, c, transport, p, settings{DisableIPCheck: true, PingIntervalSeconds: 120}, nil)
		synctest.Wait()
		for _, seconds := range []int{2, 4, 8, 16, 30, 30} {
			attempts := d.attempts.Load()
			advanceMonitor()
			st, _ = c.Status(p.ID)
			var out response
			m.publish(&st, &out)
			if st.State != core.Failed || out.RetryInSeconds[p.ID] != seconds || d.attempts.Load() != attempts+2 {
				t.Fatal(st, out.RetryInSeconds, d.attempts.Load())
			}
			if route, err := c.Route("test.invalid"); err != nil || route.Action != core.Block {
				t.Fatal("unexpected fallback", route, err)
			}
			time.Sleep(time.Duration(seconds-2) * time.Second)
			synctest.Wait()
			if d.attempts.Load() != attempts+2 {
				t.Fatal("retried too soon")
			}
		}
		d.unavailable.Store(false)
		advanceMonitor()
		st, _ = c.Status(p.ID)
		if st.NodeID != "backup" || st.State != core.Connected {
			t.Fatal(st)
		}
		c.FailSession(p.ID, st.SessionID)
		d.unavailable.Store(true)
		advanceMonitor()
		st, _ = c.Status(p.ID)
		var out response
		m.publish(&st, &out)
		if out.RetryInSeconds[p.ID] != 2 {
			t.Fatal("backoff was not reset", out.RetryInSeconds)
		}
		if err := c.Disconnect(p.ID); err != nil {
			t.Fatal(err)
		}
		attempts := d.attempts.Load()
		d.unavailable.Store(false)
		time.Sleep(time.Minute)
		synctest.Wait()
		if st, _ := c.Status(p.ID); st.State != core.Idle || d.attempts.Load() != attempts {
			t.Fatal("restarted after stop", st)
		}
	})
}

func TestMonitorOutageDuringActiveSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, c, d, p, transport := recoveryFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		d.unavailable.Store(true)
		go m.watch(ctx, c, transport, p, settings{DisableIPCheck: true, PingIntervalSeconds: 2}, nil)
		synctest.Wait()
		advanceMonitor()
		st, _ := c.Status(p.ID)
		if st.State != core.Failed {
			t.Fatal(st)
		}
		if route, err := c.Route("test.invalid"); err != nil || route.Action != core.Block {
			t.Fatal(route, err)
		}
		d.unavailable.Store(false)
		advanceMonitor()
		if st, _ := c.Status(p.ID); st.State != core.Connected || st.NodeID != "backup" {
			t.Fatal(st)
		}
	})
}

func TestNetworkRestoreChecksActiveAndRetriesOnlyWanted(t *testing.T) {
	for _, initial := range []string{"connected", "failed", "stopped"} {
		t.Run(initial, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, c, d, p, transport := recoveryFixture(t)
				transport.check = "invalid-address" // no real control socket
				e := &engine{core: c, transport: transport, config: core.Config{Profiles: []core.Profile{p}}}
				e.input.Settings = settings{DisableIPCheck: true, PingIntervalSeconds: 3600}
				e.startMonitor()
				synctest.Wait()
				e.networkChanged(false)
				synctest.Wait()
				before, _ := c.Status(p.ID)
				if initial == "failed" {
					c.FailSession(p.ID, before.SessionID)
				}
				if initial == "stopped" {
					if err := c.Disconnect(p.ID); err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(3 * time.Minute)
				synctest.Wait()
				if d.attempts.Load() != 2 || e.monitor != nil {
					t.Fatal("attempt while offline")
				}
				e.networkChanged(true)
				defer e.monitor.cancel()
				synctest.Wait()
				advanceMonitor()
				st, _ := c.Status(p.ID)
				if initial == "stopped" {
					if st.State != core.Idle || d.attempts.Load() != 2 {
						t.Fatal("manual stop overridden", st)
					}
				} else if st.State != core.Connected || st.NodeID != "backup" {
					t.Fatal("did not recover on first tick", st)
				}
			})
		})
	}
}
