package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hvpn/core"
	"hvpn/internal/packet"
	"hvpn/internal/sitecheck"
)

func TestCheckDetailsAndReviewIsolation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/down" {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(401)
	}))
	defer server.Close()
	sites := []string{server.URL + "/private", server.URL + "/down"}
	ms, details := inspectSites(t.Context(), sites, &net.Dialer{})
	if ms[0] != -1 || ms[1] != -1 || details[1].Status != 503 || details[0].State != "partial" || strings.Contains(compact(details), "/private") {
		t.Fatal("incorrect access report")
	}
	m := &monitor{}
	check := m.candidates("a", sites)
	node := core.Node{ID: "n"}
	if check.Verify(t.Context(), node, &net.Dialer{}) {
		t.Fatal("accepted failure")
	}
	check.Rejected(node, core.ErrAccess)
	var out response
	m.collect(&out)
	if len(out.Observations) != 1 || out.Observations[0].Site.Status != 401 {
		t.Fatal("rejection missing")
	}
	m.collect(&out)
	if len(out.Observations) != 0 {
		t.Fatal("repeated event")
	}
	m.requestReview("a", 1)
	if m.takeReview("a", 2) || m.takeReview("a", 1) {
		t.Fatal("stale review")
	}
	m.requestReview("a", 2)
	if !m.takeReview("a", 2) || m.takeReview("a", 2) {
		t.Fatal("duplicate review")
	}
}

func TestDirectWatcherAndOfflineRoute(t *testing.T) {
	c := mustCore(t)
	e := engine{core: c, up: &uplink{}}
	r := e.run(request{Op: "check", Host: "example.org"})
	if r.Error != "" || r.Route == nil || r.Route.Action != core.Direct || r.Running {
		t.Fatal("offline check")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	m := &monitor{samples: map[string]sample{}}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.direct(ctx, &driver{}, &net.Dialer{}, settings{DisableIPCheck: true, PingIntervalSeconds: 60}, []string{srv.URL})
	}()
	defer func() { cancel(); <-done }()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		var reply response
		m.collect(&reply)
		if reply.DirectMS > 0 {
			if len(reply.Exits) > 0 {
				t.Fatal("unexpected IP check")
			}
			return
		}
		time.Sleep(time.Millisecond * 5)
	}
	t.Fatal("missing direct probe")
}

func TestMobileDesktopMetadataRoundTrip(t *testing.T) {
	a := emptyArchive()
	a.Profiles = []object{
		{"id": "own", "type": "bypass", "name": "Home", "description": "Office", "icon": "leaf", "routing": object{"proxy": []string{"example.org"}}},
		{"id": "general", "name": "Общий", "type": "direct", "autoConnect": true, "icon": "globe", "routing": object{}},
	}
	doc, err := fromArchive([]byte(compact(a)))
	if err != nil {
		t.Fatal(err)
	}
	data, err := toArchive([]byte(compact(doc)))
	if err != nil {
		t.Fatal(err)
	}
	var restored archive
	if json.Unmarshal(data, &restored) != nil || len(restored.Profiles) != 2 ||
		text(restored.Profiles[0], "description") != "Office" || text(restored.Profiles[0], "icon") != "leaf" ||
		text(restored.Profiles[1], "icon") != "globe" || !flag(restored.Profiles[1], "autoConnect") {
		t.Fatal("metadata lost")
	}
}

func TestShareLinksAndRestrictedFragment(t *testing.T) {
	encoded := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	link := "vless://" + fresh("test") + "@vpn.invalid:443?security=tls"
	links := []string{"vmess://" + encoded(compact(object{"add": "vm.invalid", "port": "443", "id": fresh("test"), "tls": "tls", "net": "ws"})),
		"ss://" + encoded("aes-256-gcm:"+fresh("test")) + "@ss.invalid:443",
		link + "&mux=true&muxConcurrency=4&fragment=5-12,0-1,tlshello,2"}
	nodes, err := parse(strings.Join(links, "\n"))
	if err != nil || len(nodes) != 3 || len(nodes[2].extra) != 1 {
		t.Fatal("link support", err)
	}
	prior, err := parse(link)
	if err != nil || prior[0].ID != nodes[2].PreviousID || prior[0].ID == nodes[2].ID {
		t.Fatal("old identity")
	}
	restored, err := parse(string(nodes[2].storedOutbound()))
	if err != nil || len(restored) != 1 || restored[0].ID != nodes[2].ID {
		t.Fatal("round trip", err)
	}
	for _, bad := range []string{"0,1,1", "1,2-1,tlshello", "1,0,0", "1,0,tlshello,-1", "1,0,1,2,3"} {
		if fragmentOptions(bad) != nil {
			t.Fatal("bad range accepted")
		}
	}
	for _, attack := range []string{
		strings.Replace(string(nodes[2].storedOutbound()), "dialerProxy\":", "mark\":1,\"dialerProxy\":", 1),
		strings.Replace(string(nodes[2].storedOutbound()), "\"fragment\":", "\"redirect\":\"localhost\",\"fragment\":", 1),
		link + "&mux=1&muxConcurrency=5000",
	} {
		if _, err := parse(attack); err == nil {
			t.Fatal("unsafe outbound accepted")
		}
	}
}

func TestManualReviewOnlyUsesFreshMeasurementsOnce(t *testing.T) {
	m := &monitor{}
	values := map[string]int64{"one": 34}
	m.offerProbes("p", 23, values)
	if m.takeProbes("p", 24) != nil {
		t.Fatal("old session")
	}
	m.offerProbes("p", 24, values)
	if m.takeProbes("q", 24) != nil || m.takeProbes("p", 24)["one"] != 34 || m.takeProbes("p", 24) != nil {
		t.Fatal("probe lifetime")
	}
	if siteFailure(&net.DNSError{IsNotFound: true}) != "dns" || siteFailure(core.ErrBlocked) != "blocked" || siteFailure(context.DeadlineExceeded) != "timeout" {
		t.Fatal("failure reason")
	}
}

func TestManualAccessOnlyContactsSelectedSite(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/selected" {
			t.Error("unexpected request to unchecked site")
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	e := engine{core: mustCore(t), capture: &packet.Stack{}, input: config{GeneralChecks: []string{srv.URL + "/skip", srv.URL + "/selected"}}}
	i := 1
	q := request{Profile: core.General, Index: &i}
	var reply response
	if err := e.access(t.Context(), q, &reply); err != nil || len(reply.Sites) != 1 || reply.Sites[0].Status != 204 {
		t.Fatal("expected a single successful check", err)
	}
	for _, i = range []int{-1, 2} {
		if e.access(t.Context(), q, &reply) != core.ErrConfig {
			t.Fatal("invalid index")
		}
	}
}

func TestPeriodicMeasurementsRespectCooldownAndArchive(t *testing.T) {
	p := core.Profile{ID: "test", Rules: []core.Rule{{Action: core.Via, Match: core.All}}, Nodes: []core.Node{
		{ID: "main", Protocol: "proxy"}, {ID: "other", Protocol: "proxy"},
		{ID: "disabled", Protocol: "proxy", Disabled: true}, {ID: "reserve", Protocol: "proxy", Archive: true},
	}}
	driver := parityDriver{"main": 150 * time.Millisecond, "other": 30 * time.Millisecond, "reserve": time.Millisecond}
	c, err := core.New(core.Config{Profiles: []core.Profile{p}}, map[string]core.Driver{"proxy": driver}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	m := &monitor{}
	cfg := settings{SwitchThresholdMs: 800, SwitchCooldownSeconds: 120, ProbeConcurrency: 4}
	st := core.Status{ProfileID: p.ID, NodeID: "main", ConnectedAt: time.Now()}
	if m.reviewWithChecks(t.Context(), c, p, st, cfg, nil, driver["main"], false, false, nil) {
		t.Fatal("switched within cooldown")
	}
	var out response
	m.collect(&out)
	if len(out.Observations) != 1 || out.Observations[0].Node != "other" || out.Observations[0].Millis != 30 {
		t.Fatal("missing peer or unexpected archive, active or disabled node", out.Observations)
	}
}

func TestPlaybackNotVerifiedIsNotAnOutage(t *testing.T) {
	r := sitecheck.Report{State: sitecheck.Unverified, Mode: sitecheck.Required, Status: 200, Steps: []sitecheck.Step{{Label: "Видео", State: sitecheck.Unverified, Note: "Нет ссылки"}}}
	if got := resultFor(r); got.State != "unverified" || got.Reason != "" || got.blocks() || got.Note == "" {
		t.Fatal(got)
	}
	r.State = sitecheck.Failed
	if !resultFor(r).blocks() {
		t.Fatal("accepted failed service")
	}
}
