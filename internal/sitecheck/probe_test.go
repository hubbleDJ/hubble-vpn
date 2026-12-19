package sitecheck

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hvpn/core"
	"hvpn/release"
)

func TestSignedCatalog(t *testing.T) {
	raw, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	c, err := verify(raw, release.PublicKey())
	if err != nil || len(c.Services) < 7 || c.Revision != Current().Revision {
		t.Fatal("invalid bundled catalog", err)
	}
	var envelope struct{ Payload, Signature []byte }
	if json.Unmarshal(raw, &envelope) != nil || !bytes.Equal(envelope.Payload, defaults) {
		t.Fatal("re-sign changed services.json")
	}
	envelope.Payload = append(envelope.Payload, ' ')
	forged, _ := json.Marshal(envelope)
	if _, err = verify(forged, release.PublicKey()); err == nil {
		t.Fatal("unsigned update accepted")
	}
	for _, s := range c.Services {
		for _, mode := range []string{Required, Preferred, Diagnostic} {
			original := Spec{URL: s.URL, Service: s.ID, Mode: mode}
			if got := Decode(original.Encode()); !got.Valid() || got != original {
				t.Fatal(got)
			}
		}
	}
	legacy := "https://example.org/"
	if got := Decode(legacy); got.Encode() != legacy || got.Policy() != Required || got.Service != "" {
		t.Fatal(got)
	}
	for _, bad := range []string{"file:///etc", "https://example.org/?query", "https://someone@example.org/", "no|chatgpt|https://chatgpt.com/"} {
		if Decode(bad).Valid() {
			t.Fatal("invalid spec accepted")
		}
	}
}

func TestPartialAccessAndSelection(t *testing.T) {
	var n atomic.Int32
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected credentials")
		}
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "https://example.invalid/outside", 302)
		case "/challenge":
			w.WriteHeader(403)
			fmt.Fprint(w, "<title>Just a moment...</title>")
		case "/empty":
		case "/ok":
			fmt.Fprint(w, "response")
		default:
			var status int
			fmt.Sscanf(r.URL.Path, "/%d", &status)
			w.WriteHeader(status)
		}
	}))
	defer h.Close()
	d := (&net.Dialer{}).DialContext
	route := func(string) (core.Route, error) { return core.Route{Action: core.Direct, ProfileID: core.General}, nil }
	for path, state := range map[string]string{"ok": Pass, "204": Pass, "empty": Failed, "challenge": Partial, "401": Partial, "429": Partial, "redirect": Partial, "451": Failed, "403": Failed, "503": Failed} {
		before := n.Load()
		r := Probe(t.Context(), Spec{URL: h.URL + "/" + path}, d, Options{Full: true, Route: route})
		if r.State != state || r.Blocks() != (state == Failed) || n.Load() != before+1 || len(r.Steps) < 2 || r.Steps[0].Route != "direct" {
			t.Fatal(path, r)
		}
	}
	specs := []Spec{{Mode: Diagnostic, URL: h.URL + "/503"}, {Mode: Preferred, URL: h.URL + "/ok"}, {Mode: Preferred, URL: h.URL + "/403"}, {URL: h.URL + "/ok"}}
	before := n.Load()
	out := Run(t.Context(), specs, d, Options{Candidate: true})
	if !Accepted(out) || Score(out) != 1 || n.Load() != before+3 || out[0].State != Skipped {
		t.Fatal(out)
	}
	if Accepted([]Report{{}}) {
		t.Fatal("incomplete verification accepted")
	}
}

func TestScriptImageAndVideo(t *testing.T) {
	s, _ := Current().Find("youtube")
	u, _ := url.Parse(s.URL)
	page := response{url: u, data: []byte("<script src='https://ytimg.com.fake.invalid/ad.js'></script><script src='/app.js'></script><img src='https://i.ytimg.com/a.jpg'>")}
	items := discover(s, page)
	if len(items) != 3 || items[0].address != s.URL+"app.js" || items[1].address != "https://i.ytimg.com/a.jpg" || items[2].kind != "Видео" {
		t.Fatal(items)
	}
	if status, _ := checkResponse("JavaScript", 200, response{typ: "text/html", data: []byte("<html>")}); status != Failed {
		t.Fatal("block page passed as script")
	}
	if status, _ := checkResponse("API", 200, response{data: []byte("<html>")}); status != Partial {
		t.Fatal("sign-in page passed as API")
	}
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "bytes=0-16383" {
			t.Error("no range")
		}
		w.Header().Set("Content-Type", "video/mp4")
		w.WriteHeader(206)
		w.Write(bytes.Repeat([]byte("v"), 20000))
	}))
	defer h.Close()
	data, steps, err := fetch(t.Context(), (&net.Dialer{}).DialContext, s, resource{"Видео", h.URL}, 16384, false)
	if err != nil || len(data.data) != 16384 || steps[0].State != Pass {
		t.Fatal(steps, err)
	}
}

func TestBrowserEndpointRestrictedAndPinned(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var attempts atomic.Int32
	dial := func(ctx context.Context, n, a string) (net.Conn, error) {
		attempts.Add(1)
		if a != "app.example.org:443" {
			t.Error(a)
		}
		return nil, core.ErrLost
	}
	for _, test := range []struct {
		host, code string
		exact      bool
	}{
		{"example.org.attacker.invalid:443", "403", false}, {"app.example.org:443", "403", true},
		{"app.example.org:80", "403", false}, {"127.0.0.1:443", "403", false}, {"app.example.org:443", "502", false},
	} {
		var budget atomic.Int64
		budget.Store(4096)
		conn, server := net.Pipe()
		go relay(ctx, server, Service{Domains: []string{"example.org"}}, test.exact, dial, &budget)
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", test.host, test.host)
		reply, _ := io.ReadAll(conn)
		conn.Close()
		if !strings.HasPrefix(string(reply), "HTTP/1.1 "+test.code) {
			t.Fatal(test.host, string(reply))
		}
	}
	if attempts.Load() != 1 {
		t.Fatal("unexpected dial")
	}
}

type driver struct{ healthy bool }

func (driver) Probe(context.Context, core.Target) (time.Duration, error) {
	return time.Millisecond, nil
}
func (d driver) Open(_ context.Context, t core.Target) (core.Session, error) {
	return fakeSession{d.healthy || t.Node.ID == "reserve"}, nil
}

type fakeSession struct{ healthy bool }

func (fakeSession) Done() <-chan struct{} { return nil }
func (fakeSession) Close() error          { return nil }
func (f fakeSession) DialContext(context.Context, string, string) (net.Conn, error) {
	c, s := net.Pipe()
	go func() {
		defer s.Close()
		if _, err := http.ReadRequest(bufio.NewReader(s)); err != nil {
			return
		}
		if f.healthy {
			fmt.Fprint(s, "HTTP/1.1 204 No Content\r\n\r\n")
		} else {
			fmt.Fprint(s, "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n")
		}
	}()
	return c, nil
}
func TestConfirmationBeforeCutover(t *testing.T) {
	for _, healthy := range []bool{false, true} {
		p := core.Profile{ID: "profile", Nodes: []core.Node{{ID: "old", Protocol: "test"}, {ID: "reserve", Protocol: "test"}}}
		c, err := core.New(core.Config{Profiles: []core.Profile{p}}, map[string]core.Driver{"test": driver{healthy}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Restore(t.Context(), p.ID, "old"); err != nil {
			t.Fatal(err)
		}
		st, _ := c.Status(p.ID)
		sites := []Spec{{URL: "http://example.org/"}}
		before := time.Now()
		confirmed, _ := Recover(t.Context(), c, st, sites, Checks(sites, true, nil, nil), 35*time.Millisecond)
		now, _ := c.Status(p.ID)
		if time.Since(before) < 35*time.Millisecond || Accepted(confirmed) != healthy || (st.SessionID == now.SessionID) != healthy || (!healthy && now.NodeID != "reserve") {
			t.Fatal(healthy, now, confirmed)
		}
		c.Close()
	}
}

func TestExcludedHostsDoNotBecomeSuggestions(t *testing.T) {
	p := core.Profile{ID: "profile", Nodes: []core.Node{{ID: "old", Protocol: "test"}}, Rules: []core.Rule{
		{Match: core.DomainSuffix, Value: "excluded.example", Action: core.Ignore},
		{Match: core.Domain, Value: "block.example", Action: core.Block},
	}}
	c, err := core.New(core.Config{Profiles: []core.Profile{p}}, map[string]core.Driver{"test": driver{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for host, want := range map[string]core.Action{"a.excluded.example": core.Ignore, "block.example": core.Block, "cdn.example": core.Direct} {
		path, err := Routes(c, p.ID)(host)
		if err != nil || path.Action != want {
			t.Fatal(path, err)
		}
	}
}
