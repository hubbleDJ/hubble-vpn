package desktop

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"syscall"
	"time"

	"hvpn/core"
)

type accessSite = struct{ ID, URL string }

type siteResult struct {
	site   accessSite
	ms, at int64
	ok     bool
	reason string
}

// Never persist the raw transport error. It may contain a request URL,
// a proxy endpoint or credentials supplied by the underlying driver.
func siteFailure(err error) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var timeout net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "Истекло время ожидания"
	case errors.Is(err, context.Canceled):
		return "Проверка отменена"
	case errors.As(err, &dns):
		return "Ошибка DNS"
	case errors.As(err, &cert):
		return "Не удалось проверить сертификат TLS"
	case errors.As(err, &record):
		return "Ошибка TLS"
	case errors.Is(err, core.ErrBlocked):
		return "Соединение заблокировано"
	case errors.Is(err, core.ErrLost):
		return "Соединение с сервером потеряно"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "Соединение отклонено"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "Узел или сеть недоступны"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET):
		return "Соединение прервано до ответа"
	default:
		return "Не удалось получить ответ через профиль"
	}
}

func siteErrors(results []siteResult) []string {
	var failures []string
	for _, r := range results {
		if r.ok || r.reason == "" {
			continue
		}
		host := "Сайт"
		if u, err := url.Parse(r.site.URL); err == nil && u.Hostname() != "" && len(u.Hostname()) <= 253 {
			host = u.Hostname()
		}
		failures = append(failures, fmt.Sprintf("%s — %s (%d мс)", host, r.reason, r.ms))
	}
	return failures
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

// The only dialer belongs to the session under test. In particular, neither
// the system proxy nor a redirect can send a check through another route.
func probeSite(ctx context.Context, site accessSite, dial dialFunc) siteResult {
	out := siteResult{site: site, at: milliseconds()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, site.URL, nil)
	if err != nil {
		out.reason = "Некорректный адрес"
		return out
	}
	transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 65536, DialContext: dial}
	client := http.Client{Timeout: 10 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	start := time.Now()
	res, err := client.Do(req)
	out.ms = time.Since(start).Milliseconds()
	out.ok = err == nil && res.StatusCode >= 200 && res.StatusCode < 500
	if err != nil {
		out.reason = siteFailure(err)
	} else if !out.ok {
		out.reason = fmt.Sprintf("HTTP %d", res.StatusCode)
	}
	if res != nil {
		res.Body.Close()
	}
	return out
}

func probeSites(ctx context.Context, sites []accessSite, dial dialFunc) []siteResult {
	results := make([]siteResult, len(sites))
	var wg sync.WaitGroup
	workers := min(4, len(sites))
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := worker; i < len(sites) && ctx.Err() == nil; i += workers {
				results[i] = probeSite(ctx, sites[i], dial)
			}
		}()
	}
	wg.Wait()
	return results
}

// One report per attempt. Only the committed node may update the live table.
// The core joins all concurrent verifiers before calling Rejected or returning.
type accessReview struct {
	mu       sync.Mutex
	results  map[string][]siteResult
	rejected []rejection
}

type rejection struct {
	node core.Node
	err  error
}

func (r *accessReview) checks(p profile) core.CandidateChecks {
	if p.Type != "subscription" {
		return core.CandidateChecks{}
	}
	r.results = make(map[string][]siteResult)
	return core.CandidateChecks{
		Verify: func(ctx context.Context, node core.Node, d core.Dialer) bool {
			results := probeSites(ctx, p.AccessChecks, d.DialContext)
			if ctx.Err() == context.Canceled {
				return false
			}
			r.mu.Lock()
			r.results[node.ID] = results
			r.mu.Unlock()
			for _, sample := range results {
				if !sample.ok {
					return false
				}
			}
			return ctx.Err() == nil
		},
		Rejected: func(node core.Node, err error) {
			r.rejected = append(r.rejected, rejection{node, err})
		},
	}
}

// Called with b.mu held. Ignore removed and edited URLs, and slower batches
// that started before a more recent manual check of the same URL.
func (b *board) publishAccess(id string, results []siteResult) {
	if len(results) == 0 {
		return
	}
	sites := b.pub.prefs.profile(id).AccessChecks
	for _, r := range results {
		if r.site.ID == "" {
			continue
		}
		key := id + ":" + r.site.ID
		if at, _ := b.access[key]["startedAt"].(int64); at > r.at {
			continue
		}
		for _, site := range sites {
			if site != r.site {
				continue
			}
			now := milliseconds()
			v := object{"status": "error", "url": site.URL, "startedAt": r.at, "checkedAt": now, "validUntil": now + 60000}
			if r.ok {
				v["status"], v["latency"] = "available", r.ms
			} else {
				v["error"] = r.reason
			}
			b.access[key] = v
			break
		}
	}
}

// Reuse fresh manual results, including individual failures. A missing
// measurement is not evidence that the current server has failed.
func (b *board) activeSites(ctx context.Context, k *core.Core, p profile, st core.Status) {
	if st.State != core.Connected || len(p.AccessChecks) == 0 {
		return
	}
	b.mu.Lock()
	var todo []accessSite
	for _, site := range p.AccessChecks {
		v := b.access[p.ID+":"+site.ID]
		if !fresh(v) || v["url"] != site.URL {
			todo = append(todo, site)
		}
	}
	b.mu.Unlock()
	results := probeSites(ctx, todo, func(ctx context.Context, network, address string) (net.Conn, error) {
		return k.DialProfile(ctx, p.ID, st.SessionID, network, address)
	})
	b.mu.Lock()
	defer b.mu.Unlock()
	if live, now := b.status(p.ID); ctx.Err() == nil && live == k && now.SessionID == st.SessionID {
		b.publishAccess(p.ID, results)
		b.recordActiveFailure(p, st, results)
	}
}

func (b *board) failedSite(p profile) bool {
	for _, site := range p.AccessChecks {
		v := b.access[p.ID+":"+site.ID]
		if fresh(v) && v["url"] == site.URL && v["status"] == "error" {
			return true
		}
	}
	return false
}
