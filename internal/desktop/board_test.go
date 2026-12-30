package desktop

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"testing"
	"time"

	"hvpn/core"
)

func panelClient(t *testing.T, a *controller, password string) (func(string, object) object, func(object) object) {
	t.Helper()
	call := func(path string, data object) object {
		t.Helper()
		var body []byte
		if data != nil {
			var err error
			body, err = json.Marshal(data)
			if err != nil {
				t.Fatal(err)
			}
		}
		reply := a.handle(request{Version: apiVersion, Action: "panel", Path: "/api/hvpn/" + path, Body: body})
		var response struct {
			Status int
			Data   object
		}
		if json.Unmarshal(reply.Panel, &response) != nil || response.Status != 200 || password != "" && bytes.Contains(reply.Panel, []byte(password)) {
			t.Fatal("bad or unsafe response")
		}
		return response.Data
	}
	run := func(cmd object) object {
		t.Helper()
		response := call("action", cmd)
		id := response["operation"].(object)["id"]
		end := time.Now().Add(2 * time.Second)
		for time.Now().Before(end) {
			after := call("state", nil)
			list := after["operations"].([]any)
			for _, entry := range list {
				op := entry.(object)
				if op["id"] == id && op["status"] == "done" {
					return after["runtime"].(object)
				}
				if op["id"] == id && op["status"] == "error" {
					t.Fatal("command failed", cmd["action"])
				}
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("command not completed")
		return nil
	}
	return call, run
}

func TestPanelControlsAndIsolation(t *testing.T) {
	a := fixture(t)
	home := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newBoard(ctx, a, home, "not-used")
	if err := os.Mkdir(b.dir, 0700); err != nil {
		t.Fatal(err)
	}
	login, password := rand.Text(), rand.Text()
	b.pub = publication{State: json.RawMessage(`{"version":2}`), Geo: object{}, prefs: preferences{Profiles: []profile{
		{ID: "imported", Type: "openvpn", Username: login},
		{ID: "home", Type: "openvpn"},
		{ID: core.General, Type: "direct"},
	}}}
	a.otherVPN = "Other VPN (utun5)"
	call, run := panelClient(t, a, password)
	if call("state", nil)["readiness"].(object)["otherVPN"] != a.otherVPN {
		t.Fatal("missing peer notification")
	}
	runtime := run(object{"action": "start-routing", "profileId": core.General})
	waitProfiles(t, a, "idle", "idle", "connected")
	rows := runtime["profiles"].(object)
	if runtime["enforcementActive"] != true || rows[core.General].(object)["status"] != "direct" ||
		rows["imported"].(object)["requested"] != false || rows["home"].(object)["requested"] != false {
		t.Fatal("standalone routing must not request VPN connections")
	}
	if call("route", object{"host": "192.0.2.2"})["route"] != "Общий · напрямую" {
		t.Fatal("an idle VPN intercepted traffic")
	}
	run(object{"action": "stop-routing", "profileId": core.General})
	waitProfiles(t, a, "idle", "idle", "idle")
	run(object{"action": "connect", "profileId": "imported", "username": login, "secret": password})
	run(object{"action": "connect", "profileId": "home"})
	waitProfiles(t, a, "connected", "connected", "connected")
	if call("route", object{"host": "192.0.2.2"})["route"] == "" {
		t.Fatal("no route")
	}
	run(object{"action": "disconnect", "profileId": "home"})
	waitProfiles(t, a, "connected", "idle", "connected")
	run(object{"action": "stop-routing", "profileId": "general"})
	waitProfiles(t, a, "idle", "idle", "idle")
	if !b.activated() {
		t.Fatal("first start not persisted")
	}
}

func TestJournalAndRanking(t *testing.T) {
	a := fixture(t)
	b := newBoard(context.Background(), a, t.TempDir(), "unused")
	if err := os.Mkdir(b.dir, 0700); err != nil {
		t.Fatal(err)
	}
	servers := []server{{ID: "a", Enabled: true, Supported: true, Priority: -3}, {ID: "b", Enabled: true, Supported: true, Priority: -1}}
	b.pub.prefs = preferences{Settings: settings{SwitchThresholdMs: 250}, Profiles: []profile{
		{ID: "x", Type: "subscription", Configs: []configuration{{Enabled: true, Servers: servers}}, Archive: []server{{ID: "c", Enabled: true, Supported: true, Priority: 99}}},
	}}
	b.probes = map[string]object{}
	for _, id := range []string{"a", "b", "c"} {
		b.probes["x:"+id] = object{"status": "done", "latency": int64(45), "validUntil": milliseconds() + 100000}
		b.log.add(object{"profileId": "x", "serverId": id}, true)
	}
	if ranked, _ := b.ranked(b.pub.prefs.profile("x"), ""); ranked[0].ID != "b" {
		t.Fatal("priority")
	}
	b.probes["x:b"]["latency"] = int64(400)
	if ranked, _ := b.ranked(b.pub.prefs.profile("x"), ""); ranked[0].ID != "a" {
		t.Fatal("threshold")
	}
	b.flush()
	var disk journal
	disk.load(b.dir)
	if len(disk.Measurements) != 3 || disk.Next != 3 {
		t.Fatal("lost measurements")
	}
}

// No scheduler here: Start must enqueue all eligible connections itself.
func TestPanelStartRoutingWithAutoProfiles(t *testing.T) {
	a := fixture(t)
	b := newBoard(t.Context(), a, t.TempDir(), "not-used")
	if err := os.Mkdir(b.dir, 0700); err != nil {
		t.Fatal(err)
	}
	b.pub = publication{State: []byte("{}"), Geo: object{}, prefs: preferences{Profiles: []profile{
		{ID: "imported", Type: "openvpn", AutoConnect: true},
		{ID: "home", Type: "openvpn", AutoConnect: true},
		{ID: core.General, Type: "direct"},
	}}}
	call, run := panelClient(t, a, "")
	for range 2 {
		run(object{"action": "start-routing", "profileId": core.General})
		waitProfiles(t, a, "idle", "connected", "connected")
		rows := call("state", nil)["runtime"].(object)["profiles"].(object)
		if rows["imported"].(object)["status"] != "auth_required" {
			t.Fatal("expected a login prompt")
		}
		run(object{"action": "disconnect", "profileId": "home"})
		// A repeated Start while already active must preserve a manual stop.
		opts := run(object{"action": "start-routing", "profileId": core.General})
		if opts["profiles"].(object)["home"].(object)["requested"] != false {
			t.Fatal("duplicate start undid manual stop")
		}
		run(object{"action": "stop-routing", "profileId": core.General})
		waitProfiles(t, a, "idle", "idle", "idle")
	}
}
