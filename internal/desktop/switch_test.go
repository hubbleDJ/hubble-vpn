package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hvpn/core"
)

func TestSwitchPolicy(t *testing.T) {
	cfg := settings{SwitchCooldownSeconds: 120, SwitchThresholdMs: 500}
	for _, tc := range []struct {
		name          string
		current, next int64
		age           int
		priority      int
		archive, want bool
	}{
		{"working server within threshold", 433, 120, 120, 0, false, false},
		{"exact threshold", 500, 300, 120, 0, false, false},
		{"minor change across threshold", 510, 499, 120, 0, false, true},
		{"crossing threshold bypasses gain", 600, 481, 120, 0, false, true},
		{"meaningful gain", 600, 480, 120, 0, false, true},
		{"both above threshold", 1000, 799, 120, 0, false, true},
		{"above threshold bypasses cooldown", 900, 200, 1, 0, false, true},
		{"higher user priority", 433, 450, 120, 1, false, true},
		{"stay on fast archive", 100, 550, 120, 0, true, false},
		{"return from archive", 100, 400, 120, 0, true, true},
		{"healthy cooldown", 400, 250, 1, 1, false, false},
		{"slow higher priority", 430, 2486, 180, 9, false, false},
		{"no active sample", -1, 200, 120, 0, false, false},
		{"failed active bypasses cooldown", -2, 620, 1, 0, false, true},
		{"expired failure cannot force switch", -3, 100, 120, 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			active := server{ID: "live", Enabled: true, Supported: true}
			next := server{ID: "other", Enabled: true, Supported: true, Priority: tc.priority}
			p := profile{ID: "x", Type: "subscription", Configs: []configuration{{Enabled: true, Servers: []server{next}}}}
			if tc.archive {
				p.Archive = []server{active}
			} else {
				p.Configs[0].Servers = append(p.Configs[0].Servers, active)
			}
			until := milliseconds() + 60000
			b := &board{pub: publication{prefs: preferences{Profiles: []profile{p}, Settings: cfg}}, probes: map[string]object{
				"x:other": {"status": "done", "latency": tc.next, "validUntil": until},
			}}
			switch tc.current {
			case -1:
				b.probes["x:live"] = object{"status": "checking"}
			case -2:
				b.probes["x:live"] = object{"status": "error", "validUntil": until}
			case -3:
				b.probes["x:live"] = object{"status": "error", "validUntil": milliseconds() - 1}
			default:
				b.probes["x:live"] = object{"status": "done", "latency": tc.current, "validUntil": until}
			}
			items, current := b.ranked(p, "live")
			best := items[0]
			if got := shouldSwitch(current, best, cfg, time.Duration(tc.age)*time.Second); got != tc.want {
				t.Fatalf("switch = %t, want %t", got, tc.want)
			}
		})
	}
	cfg.SwitchThresholdMs = 100
	one := serverSample{candidate: candidate{server: server{ID: "a"}}, ms: 150}
	two := serverSample{candidate: candidate{server: server{ID: "b"}}, ms: 101}
	if shouldSwitch(one, two, cfg, time.Hour) {
		t.Fatal("gain below 50ms")
	}
	two.ms = 100
	if !shouldSwitch(one, two, cfg, time.Hour) {
		t.Fatal("exactly 50ms gain")
	}
}

type switchDriver struct {
	open func(context.Context, core.Target) (core.Session, error)
}

func (d switchDriver) Open(ctx context.Context, target core.Target) (core.Session, error) {
	return d.open(ctx, target)
}
func (switchDriver) Probe(_ context.Context, t core.Target) (time.Duration, error) {
	if t.Node.ID == "live" {
		return 800 * time.Millisecond, nil
	}
	return 300 * time.Millisecond, nil
}

func TestAutoSwitchFailureOnlyInHistory(t *testing.T) {
	a := fixture(t)
	if err := a.kernel.Close(); err != nil {
		t.Fatal(err)
	}
	started, finish := make(chan struct{}), make(chan struct{})
	driver := switchDriver{open: func(ctx context.Context, n core.Target) (core.Session, error) {
		if n.Node.ID == "live" {
			return testSession{}, nil
		}
		close(started)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-finish:
			return nil, errors.New("private driver detail")
		}
	}}
	nodes := []core.Node{{ID: "live", Protocol: "test"}, {ID: "other", Protocol: "test"}}
	k, err := core.New(core.Config{Profiles: []core.Profile{{ID: "x", Nodes: nodes}}}, map[string]core.Driver{"test": driver}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.kernel = k
	a.meta = []row{{ID: "x", Kind: "Xray"}}
	b := newBoard(t.Context(), a, t.TempDir(), "unused")
	if err := os.Mkdir(b.dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := profile{ID: "x", Type: "subscription", Configs: []configuration{{Enabled: true, Servers: []server{
		{ID: "live", Enabled: true, Supported: true}, {ID: "other", Enabled: true, Supported: true},
	}}}}
	b.pub = publication{State: json.RawMessage(`{"version":2}`), Geo: object{}, prefs: preferences{
		Profiles: []profile{p}, Settings: settings{SwitchThresholdMs: 500, ProbeConcurrency: 2},
	}}
	b.wanted["x"] = true
	if err := k.Restore(t.Context(), "x", "live"); err != nil {
		t.Fatal(err)
	}
	b.remember("x", "connect")
	before, _ := k.Status("x")
	call, _ := panelClient(t, a, "private driver detail")
	card := func() object { return call("state", nil)["runtime"].(object)["profiles"].(object)["x"].(object) }
	finished := make(chan string, 1)
	go func() { _, msg := b.ping(t.Context(), p, "", ""); finished <- msg }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("no switch attempt")
	}
	during := card()
	close(finish)
	if msg := <-finished; msg != "" {
		t.Fatal(msg)
	}
	for _, r := range []object{during, card()} {
		if r["status"] != "on" || r["error"] != "" || r["selectedServerId"] != "live" || r["latency"] != float64(800) {
			t.Fatal("switch misrepresented on card", r)
		}
	}
	after, _ := k.Status("x")
	if before != after || k.LastSuccessful()["x"] != "live" {
		t.Fatal("failed switch modified session", after)
	}
	var saved journal
	saved.load(b.dir)
	if len(saved.Switches) != 2 || len(saved.Measurements) != 2 {
		t.Fatal("missing history")
	}
	row := call("history?kind=switches&profileId=x", nil)["items"].([]any)[0].(object)
	if row["trigger"] != "switch_failed" || row["oldServerId"] != "live" || row["attemptedServerId"] != "other" ||
		row["newServerId"] != nil || row["error"] != describe(core.ErrOpen.Error()) ||
		row["oldLatencyMs"] != float64(800) || row["attemptedLatencyMs"] != float64(300) {
		t.Fatal("incorrect failure event", row)
	}
	savedNode, err := os.ReadFile(filepath.Join(b.dir, "last_connections.json"))
	var hint struct {
		Profiles map[string]struct{ ServerID string }
	}
	if err != nil || json.Unmarshal(savedNode, &hint) != nil || hint.Profiles["x"].ServerID != "live" {
		t.Fatal("restore hint lost")
	}
}

type measuredSwitchSession struct {
	testSession
	latency time.Duration
}

func (s measuredSwitchSession) OpeningLatency() time.Duration { return s.latency }

func TestSlowReplacementRecheckedBeforePublication(t *testing.T) {
	for _, tc := range []struct {
		actual       int
		failed, want bool
	}{{1257, false, false}, {980, false, false}, {979, false, true}, {790, false, true}, {1257, true, true}} {
		a := fixture(t)
		a.kernel.Close()
		driver := switchDriver{open: func(_ context.Context, n core.Target) (core.Session, error) {
			if n.Node.ID == "live" {
				return testSession{}, nil
			}
			return measuredSwitchSession{latency: time.Duration(tc.actual) * time.Millisecond}, nil
		}}
		nodes := []core.Node{{ID: "live", Protocol: "test"}, {ID: "next", Protocol: "test"}}
		k, err := core.New(core.Config{Profiles: []core.Profile{{ID: "x", Nodes: nodes}}}, map[string]core.Driver{"test": driver}, nil)
		if err != nil {
			t.Fatal(err)
		}
		a.kernel = k
		b := newBoard(t.Context(), a, t.TempDir(), "unused")
		p := profile{ID: "x", Type: "subscription", Configs: []configuration{{Enabled: true, Servers: []server{
			{ID: "live", Enabled: true, Supported: true}, {ID: "next", Enabled: true, Supported: true},
		}}}}
		b.pub.prefs = preferences{Profiles: []profile{p}, Settings: settings{SwitchThresholdMs: 800, ProbeConcurrency: 4}}
		b.wanted["x"] = true
		if err := k.Restore(t.Context(), "x", "live"); err != nil {
			t.Fatal(err)
		}
		start, _ := k.Status("x")
		until := milliseconds() + 60000
		b.probes["x:live"] = object{"status": "done", "latency": int64(1224), "validUntil": until}
		if tc.failed {
			b.probes["x:live"]["status"] = "error"
		}
		b.probes["x:next"] = object{"status": "done", "latency": int64(818), "validUntil": until}
		b.selectMeasured(t.Context(), k, start, false)
		after, _ := k.Status("x")
		if (after.NodeID == "next") != tc.want || !tc.want && after.SessionID != start.SessionID {
			t.Fatal(tc, after)
		}
		k.Close()
	}
}
