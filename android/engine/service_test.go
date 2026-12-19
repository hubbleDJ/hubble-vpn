package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestServiceCheckTransferAndPolicy(t *testing.T) {
	for _, v := range []string{"https://example.org/", "preferred|youtube|https://www.youtube.com/", "diagnostic||https://example.org/", "required|instagram|https://www.instagram.com/"} {
		if got := importCheck(exportCheck(v)); got != v {
			t.Fatal(got)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer server.Close()
	sites := []string{"diagnostic||" + server.URL, "preferred||" + server.URL}
	if !validChecks(sites) || !available(t.Context(), sites, &net.Dialer{}) {
		t.Fatal("optional sites blocked selection")
	}
	_, details := inspectSites(t.Context(), sites, &net.Dialer{})
	if len(details) != 2 || len(details[0].Steps) == 0 || details[0].State != "failed" || details[0].blocks() {
		t.Fatal(details)
	}
}
