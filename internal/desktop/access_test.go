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
