package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"hvpn/core"
)

func validChecks(sites []string) bool {
	if len(sites) > 50 {
		return false
	}
	for _, site := range sites {
		u, err := url.Parse(site)
		if err != nil || len(site) > 2048 || strings.ContainsAny(site, "?#\\ \r\n\t") || u.User != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" {
			return false
		}
	}
	return true
}
func client(d core.Dialer) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: d.DialContext, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 65536},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type siteCheck struct {
	Host   string
	Status int
	Millis int64
	Reason string
}

func checkSites(ctx context.Context, sites []string, d core.Dialer) []int64 {
	ms, _ := inspectSites(ctx, sites, d)
	return ms
}

// Keep paths, response bodies and raw transport errors out of the audit log.
func inspectSites(ctx context.Context, sites []string, d core.Dialer) ([]int64, []siteCheck) {
	result := make([]int64, len(sites))
	details := make([]siteCheck, len(sites))
	for i := range result {
		result[i] = -1
		details[i].Reason = "timeout"
	}
	h := client(d)
	var wg sync.WaitGroup
	width := min(4, len(sites))
	for i := 0; i < width; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := i; j < len(sites) && ctx.Err() == nil; j += width {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, sites[j], nil)
				if err != nil {
					details[j].Reason = "invalid"
					continue
				}
				entry := &details[j]
				entry.Host = req.URL.Hostname()
				start := time.Now()
				res, err := h.Do(req)
				entry.Millis = time.Since(start).Milliseconds()
				if err != nil {
					entry.Reason = siteFailure(err)
					continue
				}
				res.Body.Close()
				entry.Status = res.StatusCode
				entry.Reason = "http"
				if res.StatusCode >= 200 && res.StatusCode < 500 {
					result[j] = entry.Millis
					entry.Reason = ""
				}
			}
		}()
	}
	wg.Wait()
	return result, details
}
func available(ctx context.Context, sites []string, d core.Dialer) bool {
	for _, ms := range checkSites(ctx, sites, d) {
		if ms < 0 {
			return false
		}
	}
	return ctx.Err() == nil
}
func verifySites(sites []string) core.CandidateChecks {
	return core.CandidateChecks{Verify: func(ctx context.Context, _ core.Node, d core.Dialer) bool { return available(ctx, sites, d) }}
}
func (e *engine) checks(id string) []string {
	for _, p := range e.input.Profiles {
		if p.ID == id {
			return p.Checks
		}
	}
	return nil
}

type rejectedNode struct {
	ID, Reason string
	Site       *siteCheck `json:",omitempty"`
}

func trackedChecks(sites []string, report func(rejectedNode)) core.CandidateChecks {
	var failures sync.Map
	return core.CandidateChecks{
		Verify: func(ctx context.Context, node core.Node, d core.Dialer) bool {
			_, checks := inspectSites(ctx, sites, d)
			for _, entry := range checks {
				if entry.Reason != "" {
					failures.Store(node.ID, entry)
					return false
				}
			}
			return ctx.Err() == nil
		},
		Rejected: func(n core.Node, err error) {
			f := rejectedNode{ID: n.ID, Reason: err.Error()}
			if v, ok := failures.LoadAndDelete(n.ID); ok {
				check := v.(siteCheck)
				f.Site = &check
			}
			report(f)
		},
	}
}

func (e *engine) selectProfile(ctx context.Context, id string, reconnect bool, saved string, out *response) error {
	opts := core.Selection{Reconnect: reconnect}
	for _, p := range e.config.Profiles {
		if p.ID != id || len(p.Nodes) == 0 {
			continue
		}
		n := e.transport.nodes[p.Nodes[0].ID]
		if n.home == nil && n.vpn == nil {
			opts.FirstReady = true
			opts.Progress = e.progress
			opts.Candidates = trackedChecks(e.checks(id), func(f rejectedNode) {
				out.RejectedProfile = id
				if len(out.Rejected) < 100 {
					out.Rejected = append(out.Rejected, f)
				}
			})
			if !reconnect {
				opts.SavedNode = saved
			}
		}
	}
	return e.core.Select(ctx, id, opts)
}

func measure(ctx context.Context, d *driver, dial core.Dialer, sites []string) (time.Duration, error) {
	if len(sites) == 0 {
		return d.verify(ctx, dial)
	}
	ms := checkSites(ctx, sites[:1], dial)[0]
	if ms < 0 {
		return 0, core.ErrAccess
	}
	return time.Duration(max(ms, 1)) * time.Millisecond, nil
}

type sample struct {
	session  uint64
	latency  time.Duration
	exit     string
	observed int64
}
type monitor struct {
	manual  map[string]manualProbes
	cancel  context.CancelFunc
	mu      sync.Mutex
	samples map[string]sample
	retries map[string]time.Time
	pending []observation
	force   map[string]uint64
}

func (m *monitor) setRetry(id string, at time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if at.IsZero() {
		delete(m.retries, id)
		return
	}
	if m.retries == nil {
		m.retries = make(map[string]time.Time)
	}
	m.retries[id] = at
}

func (m *monitor) publish(s *core.Status, out *response) {
	m.mu.Lock()
	v := m.samples[s.ProfileID]
	retryAt := m.retries[s.ProfileID]
	m.mu.Unlock()
	if s.State == core.Failed && !retryAt.IsZero() {
		if out.RetryInSeconds == nil {
			out.RetryInSeconds = make(map[string]int)
		}
		out.RetryInSeconds[s.ProfileID] = max(0, int((time.Until(retryAt)+time.Second-1)/time.Second))
	}
	if s.SessionID == 0 || v.session != s.SessionID {
		return
	}
	if v.latency > 0 {
		s.Latency = v.latency
		s.Measured = true
	}
	if v.exit != "" {
		out.setExit(s.ProfileID, v)
	}
}
func (e *engine) startMonitor() {
	if e.monitor != nil {
		e.monitor.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &monitor{cancel: cancel, samples: map[string]sample{}}
	e.monitor = m
	go m.direct(ctx, e.transport, profileDialer{e.core, core.General, 0}, e.input.Settings, e.input.GeneralChecks)
	for _, p := range e.config.Profiles {
		if len(p.Nodes) == 0 {
			continue
		}
		go m.watch(ctx, e.core, e.transport, p, e.input.Settings, e.checks(p.ID))
	}
}
func exitIP(ctx context.Context, d core.Dialer, mode string) string {
	addr := "https://api.ipify.org/"
	if mode == "ipv6" {
		addr = "https://api6.ipify.org/"
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	res, err := client(d).Do(req)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 65))
	ip, e := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || len(body) > 64 || res.StatusCode != 200 || e != nil || ip.Zone() != "" || ip.Is6() != (mode == "ipv6") {
		return ""
	}
	return ip.String()
}

// Only stateless proxy subscriptions can safely be retried in the background.
// A manual disconnect clears the failure before Select takes its lock.
func (m *monitor) retrySubscription(ctx context.Context, c *core.Core, id string, sites []string) error {
	attempt, cancel := context.WithTimeout(ctx, 55*time.Second)
	defer cancel()
	return c.Select(attempt, id, core.Selection{RetryFailed: true, FirstReady: true, Candidates: m.candidates(id, sites)})
}

func (m *monitor) watch(ctx context.Context, c *core.Core, d *driver, p core.Profile, cfg settings, sites []string) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var nextIP, nextProbe, retryAt time.Time
	var retryDelay time.Duration
	backoff := func() {
		retryDelay = core.RetryDelay(retryDelay)
		retryAt = time.Now().Add(retryDelay)
		m.setRetry(p.ID, retryAt)
	}
	retryable := false
	for _, n := range p.Nodes {
		if !n.Disabled {
			item, ok := d.nodes[n.ID]
			retryable = ok && item.home == nil && item.vpn == nil
			if !retryable {
				break
			}
		}
	}
	var v sample
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		st, err := c.Status(p.ID)
		if err != nil {
			return
		}
		if retryable && st.State == core.Failed && st.LastError != core.ErrAuth.Error() {
			if !time.Now().Before(retryAt) {
				m.setRetry(p.ID, time.Time{})
				err := m.retrySubscription(ctx, c, p.ID, sites)
				if ctx.Err() != nil {
					return
				}
				now, _ := c.Status(p.ID)
				if err != nil && now.State == core.Failed && now.LastError != core.ErrAuth.Error() {
					backoff()
				} else {
					retryAt, retryDelay = time.Time{}, 0
				}
			}
			continue
		}
		if !retryAt.IsZero() {
			retryAt, retryDelay = time.Time{}, 0
			m.setRetry(p.ID, retryAt)
		}
		if st.State != core.Connected {
			continue
		}
		dial := profileDialer{c, p.ID, st.SessionID}
		if st.SessionID != v.session {
			v = sample{session: st.SessionID}
			nextIP = time.Time{}
			nextProbe = st.ConnectedAt.Add(time.Duration(cfg.PingIntervalSeconds) * time.Second)
			if retryable && st.FirstReady && time.Now().Before(nextProbe) && st.Measured && len(p.Nodes) > 1 && time.Since(st.ConnectedAt) < 10*time.Second {
				sweep, end := context.WithTimeout(ctx, 45*time.Second)
				changed := m.reviewWithChecks(sweep, c, p, st, cfg, sites, st.Latency, false, true, nil)
				end()
				if changed {
					continue
				}
			}
		}
		if !cfg.DisableIPCheck && time.Now().After(nextIP) {
			v.exit = exitIP(ctx, dial, cfg.IPMode)
			v.observed = time.Now().UnixMilli()
			nextIP = time.Now().Add(time.Minute)
		}
		item := d.nodes[st.NodeID]
		measured := m.takeProbes(p.ID, st.SessionID)
		if measured != nil {
			nextProbe = time.Time{}
		}
		if m.takeReview(p.ID, st.SessionID) {
			nextProbe = time.Time{}
		}
		if (item.home != nil || item.vpn != nil) && len(sites) > 0 && time.Now().After(nextProbe) {
			// A work tunnel may only provide private services. Do not test
			// a public URL or open another session with the same identity.
			dt, err := measure(ctx, d, dial, sites)
			v.latency = dt
			event := observation{Profile: p.ID, Node: st.NodeID, Millis: dt.Milliseconds()}
			if err != nil {
				event.Millis = -1
				event.Reason = err.Error()
			}
			m.record(event)
			nextProbe = time.Now().Add(time.Duration(cfg.PingIntervalSeconds) * time.Second)
		}
		if retryable && !time.Now().Before(nextProbe) {
			check, stop := context.WithTimeout(ctx, 10*time.Second)
			ms, err := d.verify(check, dial)
			event := observation{Profile: p.ID, Node: st.NodeID, Millis: ms.Milliseconds()}
			if err != nil {
				event.Millis = -1
				event.Reason = err.Error()
			} else {
				_, details := inspectSites(check, sites, dial)
				for _, site := range details {
					if site.Reason != "" {
						event.Site = &site
						event.Reason = core.ErrAccess.Error()
						break
					}
				}
			}
			ok := event.Reason == "" && check.Err() == nil
			if !ok && event.Reason == "" {
				event.Reason = context.DeadlineExceeded.Error()
			}
			if ctx.Err() == nil {
				m.record(event)
			}
			stop()
			if ctx.Err() != nil {
				return
			}
			if ok {
				v.latency = ms
			}
			sweep, end := context.WithTimeout(ctx, 45*time.Second)
			switched := m.reviewWithChecks(sweep, c, p, st, cfg, sites, ms, !ok, false, measured)
			end()
			if ctx.Err() != nil {
				return
			}
			if !switched && !ok {
				c.FailSession(p.ID, st.SessionID)
				if now, err := c.Status(p.ID); err == nil && now.State == core.Failed {
					backoff()
				}
			}
			nextProbe = time.Now().Add(time.Duration(cfg.PingIntervalSeconds) * time.Second)
		}
		m.mu.Lock()
		m.samples[p.ID] = v
		m.mu.Unlock()
	}
}

type choice struct {
	node core.Node
	ms   time.Duration
	tier int
}

func review(ctx context.Context, c *core.Core, p core.Profile, st core.Status, cfg settings, sites []string, ms time.Duration, failed bool) bool {
	return reviewCandidates(ctx, c, p, st, cfg, sites, ms, failed, false)
}
func reviewCandidates(ctx context.Context, c *core.Core, p core.Profile, st core.Status, cfg settings, sites []string, ms time.Duration, failed, first bool) bool {
	return (&monitor{}).reviewWithChecks(ctx, c, p, st, cfg, sites, ms, failed, first, nil)
}
func (m *monitor) reviewWithChecks(ctx context.Context, c *core.Core, p core.Profile, st core.Status, cfg settings, sites []string, ms time.Duration, failed, first bool, measured map[string]int64) bool {
	checks := m.candidates(p.ID, sites)
	if failed {
		// Race real opens immediately. The routine latency sweep below
		// waits for the entire pool and is only useful for a healthy link.
		err := c.Failover(ctx, p.ID, st.SessionID, checks)
		return err == nil || errors.Is(err, core.ErrCleanup)
	}
	threshold := time.Duration(cfg.SwitchThresholdMs) * time.Millisecond
	slow := ms > threshold
	cooldown := !first && !slow && time.Since(st.ConnectedAt) < time.Duration(cfg.SwitchCooldownSeconds)*time.Second
	var current core.Node
	for _, n := range p.Nodes {
		if n.ID == st.NodeID {
			current = n
		}
	}
	var pool []choice
	var mu sync.Mutex
	var wg sync.WaitGroup
	limit := max(threshold, ms-max(ms/5, 50*time.Millisecond))
	// Leave time for opening and site checks even when the tail stalls.
	probes, finish := context.WithTimeout(ctx, 25*time.Second)
	defer finish()
	for _, n := range p.Nodes {
		if n.ID == current.ID || n.Disabled {
			continue
		}
		// Refresh the other enabled primary nodes even during cooldown. A
		// measurement alone does not make a node eligible to take over.
		eligible := !cooldown && (slow || current.Archive && !n.Archive ||
			n.Archive == current.Archive && (n.Priority > current.Priority || first && n.Priority == current.Priority))
		if !eligible && (n.Archive || first || measured != nil) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			var dt time.Duration
			var err error
			if known, ok := measured[n.ID]; ok {
				if known < 0 {
					return
				}
				dt = time.Duration(max(known, 1)) * time.Millisecond
			} else {
				dt, err = c.ProbeNode(probes, p.ID, n.ID)
				if probes.Err() != nil {
					return
				}
				event := observation{Profile: p.ID, Node: n.ID, Millis: dt.Milliseconds()}
				if err != nil {
					event.Millis, event.Reason = -1, err.Error()
				}
				m.record(event)
			}
			if !eligible {
				return
			}
			if !current.Archive && n.Archive && dt > threshold {
				return
			}
			if err != nil || dt > limit || first && !slow && n.Archive == current.Archive && n.Priority == current.Priority && dt >= ms {
				return
			}
			tier := 0
			if n.Archive {
				tier++
			}
			if dt > threshold {
				tier += 2
			}
			mu.Lock()
			pool = append(pool, choice{n, dt, tier})
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(pool, func(i, j int) bool {
		a, b := pool[i], pool[j]
		if a.tier != b.tier {
			return a.tier < b.tier
		}
		if a.node.Priority != b.node.Priority {
			return a.node.Priority > b.node.Priority
		}
		if a.ms != b.ms {
			return a.ms < b.ms
		}
		return a.node.ID < b.node.ID
	})
	for len(pool) > 0 && ctx.Err() == nil {
		tier := pool[0].tier
		var ids []string
		compare := first && !slow && pool[0].node.Archive == current.Archive
		same := pool[0].node.Priority == current.Priority
		for len(pool) > 0 && pool[0].tier == tier && len(ids) < cfg.ProbeConcurrency {
			if compare && (pool[0].node.Priority == current.Priority) != same {
				break
			}
			ids = append(ids, pool[0].node.ID)
			pool = pool[1:]
		}
		cap := threshold
		if compare && same {
			cap = ms
		}
		if tier >= 2 {
			cap = limit
		}
		if c.ReplaceRanked(ctx, p.ID, st.SessionID, ids, cap, checks) == nil {
			return true
		}
	}
	return false
}

func siteFailure(err error) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var timeout net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.As(err, &dns):
		return "dns"
	case errors.As(err, &cert):
		return "certificate"
	case errors.As(err, &record):
		return "tls"
	case errors.Is(err, core.ErrBlocked):
		return "blocked"
	case errors.Is(err, core.ErrLost):
		return "lost"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "unreachable"
	default:
		return "network"
	}
}
