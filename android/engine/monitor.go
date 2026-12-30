package main

import (
	"context"
	"crypto/tls"
	"errors"
	"hvpn/internal/sitecheck"
	"io"
	"net"
	"net/http"
	"net/netip"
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
		if !sitecheck.Decode(site).Valid() {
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
	Host, Reason, State, Mode, Note string
	Status                          int
	Millis                          int64
	Steps                           []sitecheck.Step `json:",omitempty"`
}

func specs(sites []string) []sitecheck.Spec {
	values := make([]sitecheck.Spec, len(sites))
	for i, u := range sites {
		values[i] = sitecheck.Decode(u)
	}
	return values
}
func resultFor(r sitecheck.Report) siteCheck {
	v := siteCheck{Status: r.Status, Millis: r.MS, Mode: r.Mode, State: r.State, Steps: r.Steps, Note: r.Summary()}
	if len(r.Steps) > 0 {
		v.Host = r.Steps[0].Host
	}
	if r.State == "" {
		v.Reason = "timeout"
	} else if r.Err != nil {
		v.Reason = siteFailure(r.Err)
	} else if r.Blocks() {
		v.Reason = "http"
	}
	return v
}
func (v siteCheck) blocks() bool {
	return (sitecheck.Report{Mode: v.Mode, State: v.State}).Blocks()
}
func checkSites(ctx context.Context, sites []string, d core.Dialer) []int64 {
	ms, _ := inspectSites(ctx, sites, d)
	return ms
}
func inspectSites(ctx context.Context, sites []string, d core.Dialer) ([]int64, []siteCheck) {
	return inspect(ctx, sites, d, sitecheck.Options{Full: true})
}
func inspect(ctx context.Context, sites []string, d core.Dialer, options sitecheck.Options) ([]int64, []siteCheck) {
	reports := sitecheck.Run(ctx, specs(sites), d.DialContext, options)
	result := make([]int64, len(sites))
	details := make([]siteCheck, len(sites))
	for i, r := range reports {
		details[i] = resultFor(r)
		result[i] = r.MS
		if details[i].blocks() {
			result[i] = -1
		}
	}
	return result, details
}
func available(ctx context.Context, sites []string, d core.Dialer) bool {
	return sitecheck.Accepted(sitecheck.Run(ctx, specs(sites), d.DialContext, sitecheck.Options{Candidate: true})) && ctx.Err() == nil
}
func verifySites(sites []string) core.CandidateChecks {
	return sitecheck.Checks(specs(sites), false, nil, nil)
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
	return candidateChecks(sites, true, report)
}
func candidateChecks(sites []string, full bool, report func(rejectedNode)) core.CandidateChecks {
	var failures sync.Map
	return sitecheck.Checks(specs(sites), full, func(node core.Node, results []sitecheck.Report) {
		for _, r := range results {
			if r.Blocks() {
				failures.Store(node.ID, resultFor(r))
				break
			}
		}
	}, func(n core.Node, err error) {
		f := rejectedNode{ID: n.ID, Reason: err.Error()}
		if v, ok := failures.LoadAndDelete(n.ID); ok {
			check := v.(siteCheck)
			f.Site = &check
		}
		report(f)
	})
}

func (e *engine) reserveStarts(selected map[string]string) map[string]*selectionResult {
	starts := make(map[string]*selectionResult)
	var ids []string
	for _, p := range e.config.Profiles {
		if _, ok := selected[p.ID]; !ok || p.ID == core.General {
			continue
		}
		eligible := false
		for _, node := range p.Nodes {
			if node.Disabled {
				continue
			}
			if e.transport.nodes[node.ID].NeedsAuth {
				eligible = false
				break
			}
			eligible = true
		}
		if eligible {
			ids = append(ids, p.ID)
			starts[p.ID] = &selectionResult{}
		}
	}
	e.core.HoldRoutes(ids)
	return starts
}

func (e *engine) startAutomatic(ctx context.Context, saved map[string]string, starts map[string]*selectionResult) {
	var wg sync.WaitGroup
	for id, result := range starts {
		wg.Go(func() {
			// Each profile reports failures via its own core status. Never
			// interleave writes to the single-profile progress stream.
			_ = e.selectProfile(ctx, id, false, saved[id], result, nil)
		})
	}
	wg.Wait()
}

func (e *engine) selectProfile(ctx context.Context, id string, reconnect bool, saved string, out *selectionResult, progress func(core.SelectionProgress)) error {
	ctx = context.WithValue(ctx, pushKey{}, out)
	opts := core.Selection{Reconnect: reconnect}
	for _, p := range e.config.Profiles {
		if p.ID != id || len(p.Nodes) == 0 {
			continue
		}
		n := e.transport.nodes[p.Nodes[0].ID]
		if n.home == nil && n.vpn == nil {
			opts.FirstReady = true
			opts.Progress = progress
			opts.Candidates = candidateChecks(e.checks(id), false, func(f rejectedNode) {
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
	for len(sites) > 0 && sitecheck.Decode(sites[0]).Policy() != sitecheck.Required {
		sites = sites[1:]
	}
	if len(sites) == 0 {
		return d.verify(ctx, dial)
	}
	msList, _ := inspect(ctx, sites[:1], dial, sitecheck.Options{})
	ms := msList[0]
	if ms < 0 {
		return 0, core.ErrAccess
	}
	return time.Duration(max(ms, 1)) * time.Millisecond, nil
}

type sample struct {
	sites    []siteCheck
	sitesAt  time.Time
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

// Keep the VpnService TUN and its rules throughout an outage. Restart only
// background probes, dropping the old network's retry timers and samples.
func (e *engine) networkChanged(online bool) {
	e.offline = !online
	e.startMonitor()
	if online {
		for _, p := range e.config.Profiles {
			if st, err := e.core.Status(p.ID); err == nil && st.SessionID != 0 {
				e.monitor.requestReview(p.ID, st.SessionID)
			}
		}
	}
}

func (e *engine) startMonitor() {
	if e.monitor != nil {
		e.monitor.cancel()
		e.monitor = nil
	}
	if e.offline {
		return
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
		if retryable && st.State == core.Failed && st.LastError != core.ErrAuth.Error() && st.LastError != core.ErrPolicy.Error() {
			if !time.Now().Before(retryAt) {
				m.setRetry(p.ID, time.Time{})
				err := m.retrySubscription(ctx, c, p.ID, sites)
				if ctx.Err() != nil {
					return
				}
				now, _ := c.Status(p.ID)
				if err != nil && now.State == core.Failed && now.LastError != core.ErrAuth.Error() {
					backoff()
					if errors.Is(err, core.ErrAccess) {
						retryAt = time.Now().Add(2 * time.Minute)
						m.setRetry(p.ID, retryAt)
					}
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
			if len(sites) > 0 && retryable {
				nextProbe = st.ConnectedAt.Add(2 * time.Second)
			}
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
			var failedSites []sitecheck.Spec
			check, stop := context.WithTimeout(ctx, 10*time.Second)
			ms, err := d.verify(check, dial)
			event := observation{Profile: p.ID, Node: st.NodeID, Millis: ms.Milliseconds()}
			if err != nil {
				event.Millis = -1
				event.Reason = err.Error()
			} else {
				stop()
				detailCtx, finish := context.WithTimeout(ctx, 25*time.Second)
				_, details := inspect(detailCtx, sites, dial, sitecheck.Options{Full: true, Route: sitecheck.Routes(c, p.ID)})
				if detailCtx.Err() == nil {
					v.sites, v.sitesAt = details, time.Now()
					m.mu.Lock()
					m.samples[p.ID] = v
					m.mu.Unlock()
					count, score := 0, 0
					for _, detail := range details {
						if detail.Mode == sitecheck.Preferred {
							count++
							if detail.State == sitecheck.Pass {
								score++
							}
						}
					}
					c.ObservePreference(p.ID, st.SessionID, score, count)
				}
				// An incomplete batch is not proof of transport loss.
				finish()
				for i, site := range details {
					if site.blocks() {
						failedSites = append(failedSites, sitecheck.Decode(sites[i]))
						event.Site = &site
						event.Reason = core.ErrAccess.Error()
					}
				}
			}
			ok := event.Reason == "" && err == nil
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
			if event.Site != nil && err == nil {
				confirmed, problem := sitecheck.Recover(ctx, c, st, failedSites, m.candidates(p.ID, sites), 5*time.Second)
				if len(confirmed) > 0 && len(v.sites) == len(sites) {
					refreshed := append([]siteCheck(nil), v.sites...)
					for i, old := range sites {
						for j, check := range failedSites {
							if old == check.Encode() && confirmed[j].State != "" {
								refreshed[i] = resultFor(confirmed[j])
							}
						}
					}
					v.sites = refreshed
					m.mu.Lock()
					m.samples[p.ID] = v
					m.mu.Unlock()
				}
				if problem != nil && !sitecheck.Accepted(confirmed) && ctx.Err() == nil {
					m.record(observation{Profile: p.ID, Node: st.NodeID, Reason: "service_unavailable", Millis: -1})
				}
				nextProbe = time.Now().Add(time.Duration(cfg.PingIntervalSeconds) * time.Second)
				continue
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
