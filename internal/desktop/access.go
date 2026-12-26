package desktop

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"hvpn/internal/sitecheck"
	"io"
	"net"
	"net/url"
	"sync"
	"syscall"

	"hvpn/core"
)

type accessSite = sitecheck.Spec

type siteResult struct {
	site   accessSite
	report sitecheck.Report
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
		if !r.report.Blocks() || r.reason == "" {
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

func sampleFor(site accessSite, report sitecheck.Report, at int64) siteResult {
	out := siteResult{site: site, ms: report.MS, at: at, ok: report.State == sitecheck.Pass, report: report}
	if report.Err != nil {
		out.reason = siteFailure(report.Err)
	} else if !out.ok {
		out.reason = report.Summary()
		if report.Status >= 400 && report.State == sitecheck.Failed {
			out.reason = fmt.Sprintf("HTTP %d", report.Status)
		}
	}
	return out
}
func samplesFor(sites []accessSite, reports []sitecheck.Report, at int64) []siteResult {
	var out []siteResult
	for i, v := range reports {
		if v.State != "" && v.State != sitecheck.Skipped {
			out = append(out, sampleFor(sites[i], v, at))
		}
	}
	return out
}
func probeSite(ctx context.Context, site accessSite, dial dialFunc) siteResult {
	at := milliseconds()
	return sampleFor(site, sitecheck.Probe(ctx, site, sitecheck.Dial(dial), sitecheck.Options{Full: true}), at)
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

func (r *accessReview) checks(p profile) core.CandidateChecks { return r.evaluate(p, true) }
func (r *accessReview) evaluate(p profile, full bool) core.CandidateChecks {
	if p.Type != "subscription" {
		return core.CandidateChecks{}
	}
	r.results = make(map[string][]siteResult)
	at := milliseconds()
	return sitecheck.Checks(p.AccessChecks, full, func(n core.Node, list []sitecheck.Report) {
		samples := samplesFor(p.AccessChecks, list, at)
		r.mu.Lock()
		r.results[n.ID] = samples
		r.mu.Unlock()
	}, func(n core.Node, err error) { r.rejected = append(r.rejected, rejection{n, err}) })
}

func (r *accessReview) selected(k *core.Core, st core.Status) []siteResult {
	results := r.results[st.NodeID]
	route := sitecheck.Routes(k, st.ProfileID)
	for i := range results {
		results[i].report.SetRoutes(route)
	}
	return results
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
			v["httpStatus"], v["steps"], v["mode"], v["service"] = r.report.Status, r.report.Steps, site.Mode, site.Service
			v["blocking"] = r.report.Blocks()
			if r.report.State == sitecheck.Partial || r.report.State == sitecheck.Unverified {
				v["status"] = r.report.State
				v["error"] = r.reason
			} else if r.ok {
				v["status"], v["latency"] = "available", r.ms
			} else {
				v["error"] = r.reason
			}
			if len(r.report.Steps) > 1 {
				v["full"] = true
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
		if !fresh(v) || v["url"] != site.URL || v["mode"] != site.Mode || v["service"] != site.Service || site.Service != "" && v["full"] != true {
			todo = append(todo, site)
		}
	}
	b.mu.Unlock()
	at := milliseconds()
	results := samplesFor(todo, sitecheck.Run(ctx, todo, sitecheck.Pinned(k, p.ID, st.SessionID), sitecheck.Options{Full: true, Route: sitecheck.Routes(k, p.ID)}), at)
	b.mu.Lock()
	defer b.mu.Unlock()
	if live, now := b.status(p.ID); ctx.Err() == nil && live == k && now.SessionID == st.SessionID {
		b.publishAccess(p.ID, results)
		b.recordActiveFailure(p, st, results)
		count, score := 0, 0
		for _, s := range p.AccessChecks {
			v := b.access[p.ID+":"+s.ID]
			if s.Mode == sitecheck.Preferred && fresh(v) && v["url"] == s.URL {
				count++
				if v["status"] == "available" {
					score++
				}
			}
		}
		if count == sitecheck.PreferredCount(p.AccessChecks) {
			k.ObservePreference(p.ID, st.SessionID, score, count)
		}
	}
}

func (b *board) failedSites(p profile) []accessSite {
	var failed []accessSite
	for _, site := range p.AccessChecks {
		v := b.access[p.ID+":"+site.ID]
		if fresh(v) && v["url"] == site.URL && v["mode"] == site.Mode && v["service"] == site.Service && (v["status"] == "error" || v["status"] == "partial") && site.Policy() == sitecheck.Required {
			failed = append(failed, site)
		}
	}
	return failed
}
