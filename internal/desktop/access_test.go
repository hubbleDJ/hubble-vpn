package desktop

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"

	"hvpn/core"
	"hvpn/internal/sitecheck"
)

func TestSiteDiagnosticsAreSafe(t *testing.T) {
	site := accessSite{ID: "video", URL: "http://video.invalid/private-path"}
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{context.DeadlineExceeded, "Истекло время ожидания"},
		{&net.DNSError{Err: "private driver detail", Name: "private.invalid"}, "Ошибка DNS"},
		{syscall.ECONNREFUSED, "Соединение отклонено"},
		{errors.New("private driver detail"), "Не удалось получить ответ через профиль"},
	} {
		result := probeSite(t.Context(), site, func(context.Context, string, string) (net.Conn, error) {
			return nil, &url.Error{Op: "dial", URL: "http://private.invalid/", Err: tc.err}
		})
		details := strings.Join(siteErrors([]siteResult{result}), " ")
		if result.ok || !strings.Contains(details, "video.invalid — "+tc.reason) || strings.Contains(details, "private") {
			t.Fatal("wrong or unsafe diagnostic")
		}
	}
}

func TestSiteHTTPFailure(t *testing.T) {
	site := accessSite{ID: "video", URL: "http://video.invalid/"}
	result := probeSite(t.Context(), site, func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(time.Second))
			if req, err := http.ReadRequest(bufio.NewReader(server)); err == nil {
				req.Body.Close()
				fmt.Fprint(server, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
			}
		}()
		return client, nil
	})
	if result.ok || result.reason != "HTTP 503" {
		t.Fatal(result)
	}
}

func TestUnverifiedPlaybackDoesNotTriggerFailover(t *testing.T) {
	b, p, _ := selectionBoard(t, 200, false)
	s := p.AccessChecks[0]
	r := sitecheck.Report{State: sitecheck.Unverified, Mode: sitecheck.Required, Status: 200, Steps: []sitecheck.Step{{Label: "Видео", State: sitecheck.Unverified, Note: "Нет ссылки"}}}
	results := []siteResult{sampleFor(s, r, milliseconds())}
	b.publishAccess(p.ID, results)
	if v := b.access[p.ID+":"+s.ID]; v["status"] != "unverified" || v["blocking"] != false || len(b.failedSites(p)) > 0 || len(siteErrors(results)) > 0 {
		t.Fatal(v)
	}
}

func TestSelectionTimeoutExplanation(t *testing.T) {
	st := core.Status{LastError: context.DeadlineExceeded.Error()}
	if connectionProblem(st) != describe(st.LastError) {
		t.Fatal("assumed an access failure")
	}
	st.AccessRejected = 12
	if got := connectionProblem(st); !strings.Contains(got, "сайтов") || !strings.Contains(got, "12") {
		t.Fatal(got)
	}
}
