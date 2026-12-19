package desktop

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hvpn/core"
)

// All three "websites" live on pipes. A direct connection cannot succeed.
type siteSession struct {
	testSession
	partial bool
	closed  atomic.Bool
	hits    atomic.Int32
}

func (s *siteSession) Close() error { s.closed.Store(true); return nil }
func (s *siteSession) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	if s.closed.Load() || network != "tcp" {
		return nil, core.ErrLost
	}
	s.hits.Add(1)
	if s.partial && address == "video.invalid:80" {
		return nil, core.ErrBlocked
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		_ = server.SetDeadline(time.Now().Add(2 * time.Second))
		req, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil {
			return
		}
		req.Body.Close()
		fmt.Fprint(server, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	}()
	return client, nil
}

type siteDriver struct {
	mu       sync.Mutex
	delay    map[string]int
	partial  map[string]bool
	archived atomic.Int32
	opened   []string
	sessions map[string]*siteSession
}

func (d *siteDriver) Probe(_ context.Context, target core.Target) (time.Duration, error) {
	if target.Node.Archive {
		d.archived.Add(1)
	}
	return time.Duration(d.delay[target.Node.ID]) * time.Millisecond, nil
}
func (d *siteDriver) Open(_ context.Context, target core.Target) (core.Session, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	id := target.Node.ID
	d.opened = append(d.opened, id)
	s := &siteSession{partial: d.partial[id]}
	d.sessions[id] = s
	return s, nil
}

func selectionBoard(t *testing.T, ms int, partial bool) (*board, profile, *siteDriver) {
	t.Helper()
	a := fixture(t)
	if err := a.kernel.Close(); err != nil {
		t.Fatal(err)
	}
	d := &siteDriver{delay: map[string]int{"live": ms, "partial": 200, "best": 469, "slower": 493, "low": 50, "archive": 10},
		partial: map[string]bool{"live": partial, "partial": true}, sessions: map[string]*siteSession{}}
	p := profile{ID: "x", Type: "subscription", Configs: []configuration{{ID: "sub", Enabled: true}},
		AccessChecks: []accessSite{{ID: "video", URL: "http://video.invalid/"}, {ID: "chat", URL: "http://chat.invalid/"}, {ID: "photo", URL: "http://photo.invalid/"}}}
	var nodes []core.Node
	for _, n := range []server{{"live", true, true, -1, false}, {"slower", true, true, 1, false}, {"low", true, true, -2, false}, {"partial", true, true, 5, false}, {"best", true, true, 1, false}, {"archive", true, true, 30, false}} {
		archive := n.ID == "archive"
		if archive {
			p.Archive = append(p.Archive, n)
		} else {
			p.Configs[0].Servers = append(p.Configs[0].Servers, n)
		}
		nodes = append(nodes, core.Node{ID: n.ID, Protocol: "test", Priority: n.Priority, Archive: archive})
	}
	const groupSize = 3 // Exercise the boundary before the fourth primary.
	k, err := core.New(core.Config{Profiles: []core.Profile{{ID: "x", Nodes: nodes}}, ParallelProbes: groupSize, MaxLatency: 500 * time.Millisecond}, map[string]core.Driver{"test": d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.kernel = k
	a.meta = []row{{ID: "x", Kind: "Xray"}}
	b := newBoard(t.Context(), a, t.TempDir(), "unused")
	if err := os.Mkdir(b.dir, 0700); err != nil {
		t.Fatal(err)
	}
	b.pub = publication{State: json.RawMessage("{\"version\":2}"), Geo: object{}, prefs: preferences{Profiles: []profile{p}, Settings: settings{SwitchThresholdMs: 500, SwitchCooldownSeconds: 120, ProbeConcurrency: groupSize}}}
	b.wanted["x"] = true
	if err := k.Restore(t.Context(), "x", "live"); err != nil {
		t.Fatal(err)
	}
	b.remember("x", "connect")
	return b, p, d
}

func TestSelectBeforeArchive(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ms      int
		partial bool
	}{
		{"slow and partially reachable", 2486, true},
		{"slow alone", 2486, false},
		{"one site failed within threshold", 185, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, p, d := selectionBoard(t, tc.ms, tc.partial)
			if tc.partial {
				b.measured["x"] = time.Now()
				r, msg := b.check(t.Context(), p, "", false)
				if msg != "" || r["availableCount"] != 2 || !b.measured["x"].IsZero() {
					t.Fatal(r, msg)
				}
			}
			r, msg := b.ping(t.Context(), p, "", "")
			_, st := b.status("x")
			if msg != "" || st.NodeID != "best" || d.archived.Load() != 0 || r["checkedCount"] != 5 || !slices.Contains(d.opened, "partial") || slices.Contains(d.opened, "low") {
				t.Fatal(st, d.opened, r, msg)
			}
			if !d.sessions["partial"].closed.Load() || d.sessions["best"].closed.Load() || !d.sessions["live"].closed.Load() || (d.sessions["slower"] != nil && !d.sessions["slower"].closed.Load()) {
				t.Fatal("wrong session closed")
			}
			for _, id := range []string{"live", "partial", "best"} {
				if d.sessions[id].hits.Load() != 3 {
					t.Fatal(id, "did not check all three sites exactly once")
				}
			}
			for _, site := range p.AccessChecks {
				if b.access["x:"+site.ID]["status"] != "available" {
					t.Fatal("stale access result", site.ID)
				}
			}
			rows := b.log.Switches
			if tc.partial {
				if len(rows) != 4 || rows[1]["trigger"] != "access_failed" || !strings.Contains(fmt.Sprint(rows[1]["siteErrors"]), "video.invalid") {
					t.Fatal(rows)
				}
				rows = rows[1:]
			}
			if len(rows) != 3 || rows[1]["error"] != describe(core.ErrAccess.Error()) || rows[2]["newLatencyMs"] != int64(469) ||
				!strings.Contains(fmt.Sprint(rows[1]["siteErrors"]), "video.invalid — Соединение заблокировано") {
				t.Fatal(b.log.Switches)
			}
		})
	}
}

func TestManualReconnectAndStartup(t *testing.T) {
	b, p, d := selectionBoard(t, 2486, false)
	// Neither a normal retry nor a manual reconnect can reuse the saved hint.
	run := func(action string, restore bool) string {
		_, msg := b.execute(t.Context(), commandData{Action: action, ProfileID: "x", restore: restore}, p, false)
		return msg
	}
	if msg := run("reconnect", false); msg != "" {
		t.Fatal(msg)
	}
	if !slices.Contains(d.opened, "partial") || !slices.Contains(d.opened, "best") || slices.Contains(d.opened, "low") || d.archived.Load() != 0 {
		t.Fatal("manual selection", d.opened)
	}
	if msg := run("disconnect", false); msg != "" {
		t.Fatal(msg)
	}
	d.delay["best"] = 2486
	if msg := run("reconnect-profile", true); msg != "" {
		t.Fatal(msg)
	}
	_, st := b.status("x")
	if st.NodeID != "best" || st.Measured || !b.measured["x"].IsZero() {
		t.Fatal("startup hint not scheduled for review", st)
	}
	if msg := run("disconnect", false); msg != "" {
		t.Fatal(msg)
	}
	// Hold the former hint to the same site check as every other node.
	// The first verified primary is provisional until the background pass.
	d.partial["best"], d.partial["live"], d.partial["low"] = true, true, true
	if msg := run("reconnect-profile", false); msg != "" {
		t.Fatal(msg)
	}
	_, st = b.status("x")
	if st.NodeID != "slower" || !st.FirstReady || b.restored[p.ID] != st.SessionID {
		t.Fatal("retry reused stale hint", st)
	}
}

func TestHigherPriorityOnFirstReview(t *testing.T) {
	b, p, d := selectionBoard(t, 350, false)
	for _, action := range []string{"disconnect", "reconnect-profile"} {
		if _, msg := b.execute(t.Context(), commandData{Action: action, ProfileID: "x", restore: action == "reconnect-profile"}, p, true); msg != "" {
			t.Fatal(msg)
		}
	}
	if _, msg := b.ping(t.Context(), p, "", ""); msg != "" {
		t.Fatal(msg)
	}
	if _, st := b.status("x"); st.NodeID != "best" || d.archived.Load() != 0 {
		t.Fatal("cooldown kept low priority hint", st)
	}
}

func TestNoPassingReplacement(t *testing.T) {
	for _, manual := range []bool{false, true} {
		b, p, d := selectionBoard(t, 2486, true)
		for id := range d.delay {
			d.partial[id] = true
		}
		k, before := b.status("x")
		active := d.sessions["live"]
		if manual {
			_, msg := b.execute(t.Context(), commandData{Action: "reconnect", ProfileID: "x"}, p, false)
			if msg != describe(core.ErrAccess.Error()) {
				t.Fatal(msg)
			}
		} else {
			_, _ = b.ping(t.Context(), p, "", "")
		}
		_, st := b.status("x")
		if st.SessionID != before.SessionID || st.State != core.Connected || active.closed.Load() || k.LastSuccessful()["x"] != "live" || d.archived.Load() != 1 {
			t.Fatal("lost original connection", st, d.opened)
		}
	}
}

func TestFourthPrimaryPassesAllSites(t *testing.T) {
	for _, action := range []string{"connect", "reconnect", "ping-profile"} {
		t.Run(action, func(t *testing.T) {
			b, p, d := selectionBoard(t, 2486, false)
			d.partial["best"], d.partial["slower"] = true, true
			if action == "connect" {
				// In a race, cancellation may legitimately skip the slowest
				// losers. Use a single slot to exercise four complete checks.
				k, _ := b.status(p.ID)
				var ordered []core.Node
				for _, id := range []string{"partial", "best", "slower", "low", "archive"} {
					ordered = append(ordered, core.Node{ID: id, Protocol: "test", Archive: id == "archive"})
				}
				if err := k.Apply(core.Config{Profiles: []core.Profile{{ID: p.ID, Nodes: ordered}}, ParallelProbes: 1}, map[string]core.Driver{"test": d}); err != nil {
					t.Fatal(err)
				}
				if _, msg := b.execute(t.Context(), commandData{Action: "disconnect", ProfileID: "x"}, p, false); msg != "" {
					t.Fatal(msg)
				}
			}
			if _, msg := b.execute(t.Context(), commandData{Action: action, ProfileID: "x"}, p, false); msg != "" {
				t.Fatal(msg)
			}
			_, st := b.status("x")
			if st.NodeID != "low" || d.archived.Load() != 0 || !d.sessions["live"].closed.Load() {
				t.Fatal("fourth primary should win before archive", st, d.opened)
			}
			for _, id := range []string{"partial", "best", "slower", "low"} {
				if s := d.sessions[id]; s == nil || s.hits.Load() != 3 || s.closed.Load() != (id != "low") {
					t.Fatal("wrong session lifetime or incomplete checks", id)
				}
			}
			for _, site := range p.AccessChecks {
				if b.access["x:"+site.ID]["status"] != "available" {
					t.Fatal("losing check published", site.ID)
				}
			}
			var j journal
			j.load(b.dir)
			var failed []string
			for _, row := range j.Switches {
				if row["trigger"] != "candidate_failed" && row["trigger"] != "switch_failed" {
					continue
				}
				if (action == "ping-profile") != (row["trigger"] == "switch_failed") ||
					!strings.Contains(fmt.Sprint(row["siteErrors"]), "video.invalid — Соединение заблокировано") {
					t.Fatal(row)
				}
				failed = append(failed, row["attemptedServerId"].(string))
			}
			if !slices.Equal(failed, []string{"partial", "best", "slower"}) {
				t.Fatal("missing or reordered diagnostics", failed)
			}
		})
	}
}

// Hold the first group in Open. A smaller hidden limit would leave the
// barrier waiting, and a larger one could start the next group prematurely.
type gatedSiteDriver struct {
	*siteDriver
	entered chan string
	resume  chan struct{}
}

func (d *gatedSiteDriver) Open(ctx context.Context, target core.Target) (core.Session, error) {
	d.entered <- target.Node.ID
	select {
	case <-d.resume:
		return d.siteDriver.Open(ctx, target)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestServerSelectionUsesConfiguredConcurrency(t *testing.T) {
	for _, width := range []int{4, 8, 16} {
		for _, action := range []string{"connect", "reconnect", "ping-profile"} {
			t.Run(fmt.Sprintf("%s/%d", action, width), func(t *testing.T) {
				b, p, d := selectionBoard(t, 2486, false)
				k, old := b.status(p.ID)
				t.Cleanup(func() { _ = k.Close() })
				if action == "connect" {
					if _, msg := b.execute(t.Context(), commandData{Action: "disconnect", ProfileID: p.ID}, p, false); msg != "" {
						t.Fatal(msg)
					}
				}
				p.Archive = nil
				p.Configs[0].Servers = []server{{ID: "live", Enabled: true, Supported: true}}
				nodes := []core.Node{{ID: "live", Protocol: "test"}}
				expected := map[string]bool{}
				for i := 0; i <= width; i++ {
					id := fmt.Sprintf("node-%d", i)
					nodes = append(nodes, core.Node{ID: id, Protocol: "test", Priority: width - i})
					p.Configs[0].Servers = append(p.Configs[0].Servers, server{ID: id, Enabled: true, Supported: true, Priority: width - i})
					d.delay[id] = 100 + i
					if i < width {
						expected[id] = true
					}
				}
				gate := &gatedSiteDriver{d, make(chan string, width+2), make(chan struct{})}
				cfg := core.Config{Profiles: []core.Profile{{ID: p.ID, Nodes: nodes}}, ParallelProbes: width, MaxLatency: 500 * time.Millisecond}
				if err := k.Apply(cfg, map[string]core.Driver{"test": gate}); err != nil {
					t.Fatal(err)
				}
				b.pub.prefs.Profiles = []profile{p}
				b.pub.prefs.Settings.ProbeConcurrency = width
				done := make(chan string, 1)
				go func() {
					_, msg := b.execute(t.Context(), commandData{Action: action, ProfileID: p.ID}, p, false)
					done <- msg
				}()
				timer := time.NewTimer(3 * time.Second)
				defer timer.Stop()
				for len(expected) > 0 {
					select {
					case id := <-gate.entered:
						if !expected[id] {
							t.Fatalf("unexpected candidate %s", id)
						}
						delete(expected, id)
					case <-timer.C:
						t.Fatalf("expected %d concurrent candidates, missing %d", width, len(expected))
					}
				}
				if _, st := b.status(p.ID); action != "connect" && old.SessionID != st.SessionID {
					t.Fatal("live session changed during checks")
				}
				close(gate.resume)
				if msg := <-done; msg != "" {
					t.Fatal(msg)
				}
				_, st := b.status(p.ID)
				if action == "connect" {
					// Initial admission now follows verified completion order.
					valid := false
					for i := 0; i < width; i++ {
						valid = valid || st.NodeID == fmt.Sprintf("node-%d", i)
					}
					if !valid || !st.FirstReady || len(gate.entered) != 0 {
						t.Fatal("not a verified first-group candidate", st)
					}
				} else if st.NodeID != "node-0" || len(gate.entered) != 0 {
					t.Fatal("ranking or batch boundary changed", st.NodeID, len(gate.entered))
				}
			})
		}
	}
}

func TestFirstReviewPrefersFasterEqualPriority(t *testing.T) {
	b, p, d := selectionBoard(t, 350, false)
	for i := range p.Configs[0].Servers {
		p.Configs[0].Servers[i].Priority = 0
	}
	_, start := b.status(p.ID)
	b.restored[p.ID] = start.SessionID
	if _, msg := b.ping(t.Context(), p, "", ""); msg != "" {
		t.Fatal(msg)
	}
	if _, st := b.status(p.ID); st.NodeID != "low" || d.archived.Load() != 0 || !d.sessions["live"].closed.Load() {
		t.Fatal(st, d.opened)
	}
}
