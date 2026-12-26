package desktop

import (
	"context"
	"errors"

	"sort"
	"sync"
	"time"

	"hvpn/core"
	"hvpn/drivers/xray"
	"hvpn/internal/sitecheck"
)

type manualDirectCheck struct{}

type candidate struct {
	server
	archive bool
}

func (p profile) nodes(cid, sid string) []candidate {
	skip := map[string]bool{}
	current := map[string]bool{}
	byID := map[string]candidate{}
	order := []string{}
	add := func(row server, archive bool) {
		if row.Filtered || sid != "" && sid != row.ID || !row.Supported || !row.Enabled {
			return
		}
		if prev, ok := byID[row.ID]; !ok {
			order = append(order, row.ID)
		} else if prev.Priority >= row.Priority {
			return
		}
		byID[row.ID] = candidate{row, archive}
	}
	for _, cfg := range p.Configs {
		for _, row := range cfg.Servers {
			current[row.ID] = true
			if !row.Filtered && !row.Enabled {
				skip[row.ID] = true
			}
			if cfg.Enabled && (cid == "" || cfg.ID == cid) {
				add(row, false)
			}
		}
	}
	if cid == "" || cid == "archive" {
		for _, row := range p.Archive {
			if !current[row.ID] {
				add(row, true)
			}
		}
	}
	out := make([]candidate, 0, len(order))
	for _, id := range order {
		if !skip[id] {
			out = append(out, byID[id])
		}
	}
	return out
}

func (b *board) currentCapture() *capture {
	b.a.mu.Lock()
	defer b.a.mu.Unlock()
	return b.a.tun
}

func (b *board) ping(ctx context.Context, p profile, cid, sid string) (object, string) {
	return b.pingSubscription(ctx, p, cid, sid, false)
}

// The scheduler probes the active node before measuring unrelated servers.
// Manual measurements still produce the complete requested report.
func (b *board) pingSubscription(ctx context.Context, p profile, cid, sid string, automatic bool) (object, string) {
	link := b.currentCapture()
	k, start := b.status(p.ID)
	if k == nil {
		return nil, "Проверка недоступна. Проверь системную службу."
	}
	nodes := p.nodes(cid, sid)
	if len(nodes) == 0 {
		return nil, "Нет включённых серверов для проверки."
	}
	full := cid == "" && sid == ""
	var primary, reserve []candidate
	for _, n := range nodes {
		if full && n.archive && n.ID != start.NodeID {
			reserve = append(reserve, n)
		} else {
			primary = append(primary, n)
		}
	}
	b.mu.Lock()
	cfg := b.pub.prefs.Settings
	b.mu.Unlock()
	var sites sync.WaitGroup
	if full && start.State == core.Connected && len(p.AccessChecks) > 0 {
		sites.Add(1)
		go func() { defer sites.Done(); b.activeSites(ctx, k, p, start) }()
	}
	var count, available int
	if automatic && full && start.State == core.Connected {
		for i, n := range primary {
			if n.ID != start.NodeID {
				continue
			}
			count, available = b.measure(ctx, k, p.ID, primary[i:i+1], cfg)
			primary = append(primary[:i], primary[i+1:]...)
			sites.Wait()
			if b.recoverUnhealthy(ctx, k, start) {
				return object{"checkedCount": count, "availableCount": available}, ""
			}
			break
		}
	}
	n, ok := b.measure(ctx, k, p.ID, primary, cfg)
	count += n
	available += ok
	sites.Wait()
	// Finish the primary decision before starting any archive probes.
	if ctx.Err() == nil {
		needReserve := b.selectMeasured(ctx, k, start, true)
		if full && needReserve && ctx.Err() == nil {
			n, ok := b.measure(ctx, k, p.ID, reserve, cfg)
			count += n
			available += ok
			b.selectMeasured(ctx, k, start, false)
		}
	}
	result := object{"checkedCount": count, "availableCount": available}
	if available == 0 {
		if ctx.Err() == nil && cid == "" && sid == "" {
			if msg := uplinkMessage(b.a.recheck(link)); msg != "" {
				return result, msg
			}
		}
		return result, "Нет ответивших серверов."
	}
	return result, ""
}

// Return true when the check is stale or recovery supersedes optimization.
func (b *board) recoverUnhealthy(ctx context.Context, k *core.Core, start core.Status) bool {
	id := start.ProfileID
	b.mu.Lock()
	defer b.mu.Unlock()
	live, st := b.status(id)
	if ctx.Err() != nil || live != k || !b.wanted[id] || st.State != core.Connected || start.SessionID != st.SessionID {
		return true
	}
	p := b.pub.prefs.profile(id)
	_, current := b.ranked(p, st.NodeID)
	failedSites := b.failedSites(p)
	if !current.failed && len(failedSites) == 0 {
		b.clearRetry(id)
		return false
	}
	serviceFailure := !current.failed
	current.ID, current.failed = st.NodeID, true
	var review accessReview
	b.mu.Unlock()
	var err error
	var confirmed []sitecheck.Report
	at := milliseconds()
	if serviceFailure {
		confirmed, err = sitecheck.Recover(ctx, k, st, failedSites, review.checks(p), 5*time.Second)
	} else {
		err = k.Failover(ctx, id, st.SessionID, review.checks(p))
	}
	b.mu.Lock()
	live, after := b.status(id)
	if ctx.Err() != nil || live != k || !b.wanted[id] {
		return true
	}
	if serviceFailure && after.State == core.Failed && after.LastError == core.ErrAccess.Error() {
		b.remember(id, "engine_lost")
		b.log.add(object{"profileId": id, "trigger": "switch_failed", "error": "Обязательная проверка не пройдена. Трафик заблокирован до подключения. Сервер исключён на 15 минут."}, false)
		b.flush()
	}
	if serviceFailure && after.SessionID == st.SessionID && after.State == core.Connected {
		b.publishAccess(id, samplesFor(failedSites, confirmed, at))
		b.measured[id] = time.Now()
		b.clearRetry(id)
		if !sitecheck.Accepted(confirmed) {
			b.log.add(object{"profileId": id, "trigger": "switch_failed", "error": "Подходящей замены нет. Сохраняем подключение до следующей проверки."}, false)
			b.flush()
		}
		return true
	}
	if b.recordRejected(id, &review, &current, nil) {
		b.flush()
	}
	if err == nil || errors.Is(err, core.ErrCleanup) {
		if _, ok := review.results[after.NodeID]; ok && after.SessionID != st.SessionID {
			b.remember(id, "auto")
			b.publishAccess(id, review.selected(k, after))
			b.measured[id] = time.Now()
		}
	} else if after.SessionID == st.SessionID && after.State == core.Connected {
		// Keep routing through the existing tunnel until a replacement
		// passes. Recheck sooner than the normal latency interval.
		delete(b.measured, id)
		b.scheduleRetry(p, 0)
	}
	return true
}

func (b *board) pingSource(ctx context.Context, sourceID, serverID string) (object, string) {
	b.mu.Lock()
	prefs := b.pub.prefs
	b.mu.Unlock()
	var nodes []candidate
	seen := map[string]bool{}
	for _, source := range prefs.SourceLibrary {
		if source.ID != sourceID || source.Type != "subscription" {
			continue
		}
		for _, row := range source.Servers {
			if row.Supported && !seen[row.ID] && (serverID == "" || row.ID == serverID) {
				nodes = append(nodes, candidate{server: row})
				seen[row.ID] = true
			}
		}
	}
	if len(nodes) == 0 {
		return nil, "Нет доступных для проверки серверов."
	}
	b.a.mu.Lock()
	k, catalog, rt, mode := b.a.kernel, b.a.data, b.a.runtime, b.a.mode
	b.a.mu.Unlock()
	if k == nil || catalog == nil {
		return nil, "Проверка недоступна. Проверь системную службу."
	}
	driver := catalog.SourceDriver(rt, mode)
	count, available := b.measureNodes(ctx, k, "source:"+sourceID, nodes, prefs.Settings, driver)
	result := object{"checkedCount": count, "availableCount": available}
	if ctx.Err() != nil {
		return result, "Отменено."
	}
	if available == 0 {
		return result, "Нет ответивших серверов."
	}
	return result, ""
}

func (b *board) measure(ctx context.Context, k *core.Core, id string, nodes []candidate, cfg settings) (int, int) {
	return b.measureNodes(ctx, k, id, nodes, cfg, nil)
}

func (b *board) measureNodes(ctx context.Context, k *core.Core, id string, nodes []candidate, cfg settings, source core.Driver) (int, int) {
	if len(nodes) == 0 {
		return 0, 0
	}
	b.mu.Lock()
	for _, n := range nodes {
		b.probes[id+":"+n.ID] = object{"status": "checking"}
	}
	b.mu.Unlock()
	jobs := make(chan candidate)
	var group sync.WaitGroup
	count, available := 0, 0
	for range min(k.ParallelProbes(), len(nodes)) {
		group.Add(1)
		go func() {
			defer group.Done()
			for n := range jobs {
				var ms time.Duration
				var err error
				if source != nil {
					ms, err = k.ProbeSource(ctx, core.Node{ID: n.ID, Protocol: xray.Protocol, SharedProbe: true}, source)
				} else {
					ms, err = k.ProbeNode(ctx, id, n.ID)
				}
				key := id + ":" + n.ID
				b.mu.Lock()
				if ctx.Err() != nil {
					delete(b.probes, key)
					b.mu.Unlock()
					continue
				}
				count++
				rec := object{"profileId": id, "serverId": n.ID, "archived": n.archive, "priority": n.Priority, "available": err == nil}
				at := milliseconds()
				v := object{"checkedAt": at, "validUntil": at + int64(max(180, cfg.PingIntervalSeconds*3))*1000}
				if err != nil {
					v["status"], v["error"] = "error", describe(err.Error())
					rec["status"] = "unavailable"
				} else {
					available++
					v["status"], v["latency"] = "done", ms.Milliseconds()
					rec["status"], rec["latencyMs"] = "available", ms.Milliseconds()
				}
				b.probes[key] = v
				if source == nil {
					b.log.add(rec, true)
				}
				b.mu.Unlock()
			}
		}()
	}
	for _, n := range nodes {
		jobs <- n
	}
	close(jobs)
	group.Wait()
	b.mu.Lock()
	b.flush()
	b.mu.Unlock()
	return count, available
}

type serverSample struct {
	candidate
	ms     int64
	failed bool
}

func (s serverSample) tier(cfg settings) int {
	tier := 0
	if s.ms > int64(cfg.SwitchThresholdMs) {
		tier += 2
	}
	if s.archive {
		tier++
	}
	return tier
}

// Use current priorities even if they changed during the batch. Missing or
// expired measurements alone are not evidence of a failure.
func (b *board) ranked(p profile, currentID string) ([]serverSample, serverSample) {
	cfg := b.pub.prefs.Settings
	var items []serverSample
	var current serverSample
	for _, n := range p.nodes("", "") {
		v := b.probes[p.ID+":"+n.ID]
		if !fresh(v) {
			continue
		}
		if n.ID == currentID && v["status"] == "error" {
			current = serverSample{candidate: n, failed: true}
		}
		ms, ok := v["latency"].(int64)
		if v["status"] != "done" || !ok || ms < 0 {
			continue
		}
		s := serverSample{candidate: n, ms: ms}
		if n.ID == currentID {
			current = s
		}
		items = append(items, s)
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, c := items[i], items[j]
		if a.tier(cfg) != c.tier(cfg) {
			return a.tier(cfg) < c.tier(cfg)
		}
		if a.Priority != c.Priority {
			return a.Priority > c.Priority
		}
		return a.ms < c.ms
	})
	return items, current
}

// A working session must still benefit at open time. A slow fallback needs
// both 20% and 50 ms, unless the actual connection is within the threshold.
// Failed sessions prioritise restoring access even if all candidates are slow.
func replacementLimit(current serverSample, tier int, cfg settings) time.Duration {
	threshold := time.Duration(cfg.SwitchThresholdMs) * time.Millisecond
	if tier < 2 {
		return threshold
	}
	if current.failed {
		return 0
	}
	old := time.Duration(current.ms) * time.Millisecond
	return max(threshold, old-max(old/5, 50*time.Millisecond))
}

func shouldSwitch(current, best serverSample, cfg settings, age time.Duration) bool {
	if current.ID == "" || best.ID == "" || current.ID == best.ID {
		return false
	}
	if current.failed {
		return true
	}
	limit := int64(cfg.SwitchThresholdMs)
	if current.ms > limit && best.ms <= limit {
		return true
	}
	if best.tier(cfg) > current.tier(cfg) {
		return false
	}
	if current.ms > limit {
		return time.Duration(best.ms)*time.Millisecond <= replacementLimit(current, best.tier(cfg), cfg)
	}
	if age < time.Duration(cfg.SwitchCooldownSeconds)*time.Second {
		return false
	}
	return current.archive && !best.archive || best.Priority > current.Priority
}

// The first pass considers only fast primaries. Return true only if the
// second pass (fast archive, then slow fallbacks) is still needed.
func (b *board) selectMeasured(ctx context.Context, k *core.Core, start core.Status, primary bool) bool {
	id := start.ProfileID
	b.mu.Lock()
	defer b.mu.Unlock()
	live, st := b.status(id)
	p := b.pub.prefs.profile(id)
	cfg := b.pub.prefs.Settings
	items, current := b.ranked(p, st.NodeID)
	if start.SessionID == 0 {
		// A manual full measurement of a disconnected profile also covers the archive.
		return primary
	}
	if ctx.Err() != nil || live != k || !b.wanted[id] || st.State != core.Connected || start.SessionID != st.SessionID {
		return false
	}
	if len(b.failedSites(p)) > 0 {
		current.ID = st.NodeID
		current.failed = true
	}
	if current.ID == "" {
		return false
	}
	age := time.Since(st.ConnectedAt)
	// Evaluate a first-ready session once, including equally preferred peers.
	firstReview := b.restored[id] == st.SessionID
	if firstReview {
		delete(b.restored, id)
		age = max(age, time.Duration(cfg.SwitchCooldownSeconds)*time.Second)
	}
	var eligible []serverSample
	for _, next := range items {
		faster := firstReview && next.ID != current.ID && next.tier(cfg) == 0 && current.tier(cfg) == 0 && next.Priority == current.Priority && next.ms < current.ms
		if (next.tier(cfg) == 0) == primary && (faster || shouldSwitch(current, next, cfg, age)) {
			eligible = append(eligible, next)
		}
	}
	dirty := false
	defer func() {
		if dirty {
			b.flush()
		}
	}()
	for len(eligible) > 0 && ctx.Err() == nil {
		// Never speculate across archive or threshold boundaries.
		tier := eligible[0].tier(cfg)
		width := k.ParallelProbes()
		// Keep priority upgrades separate from same-priority speed comparisons.
		compareLatency := firstReview && !current.failed && current.tier(cfg) == 0 && tier == 0
		var ids []string
		for _, next := range eligible {
			if compareLatency && (next.Priority == current.Priority) != (eligible[0].Priority == current.Priority) {
				break
			}
			if len(ids) == width || next.tier(cfg) != tier {
				break
			}
			ids = append(ids, next.ID)
		}
		batch := eligible[:len(ids)]
		eligible = eligible[len(ids):]
		limit := replacementLimit(current, tier, cfg)
		if compareLatency && batch[0].Priority == current.Priority {
			limit = time.Duration(current.ms) * time.Millisecond
		}
		var review accessReview
		b.mu.Unlock()
		err := k.ReplaceRanked(ctx, id, st.SessionID, ids, limit, review.checks(p))
		b.mu.Lock()
		live, after := b.status(id)
		if live != k || !b.wanted[id] || ctx.Err() != nil {
			return false
		}
		if b.recordRejected(id, &review, &current, batch) {
			dirty = true
		}
		if err == nil || errors.Is(err, core.ErrCleanup) {
			if _, passed := review.results[after.NodeID]; passed && after.SessionID != st.SessionID {
				b.remember(id, "auto")
				b.publishAccess(id, review.selected(k, after))
				b.measured[id] = time.Now()
			}
			return false
		}
		if after.SessionID != st.SessionID || errors.Is(err, core.ErrBusy) || errors.Is(err, context.Canceled) || errors.Is(err, core.ErrAuth) {
			return false
		}
	}
	return primary && (current.failed || current.ms > int64(cfg.SwitchThresholdMs))
}

func (b *board) check(ctx context.Context, p profile, cid string, latency bool) (object, string) {
	var link *capture
	if p.ID == core.General && latency {
		link = b.currentCapture()
	}
	k, st := b.status(p.ID)
	if k == nil || st.State != core.Connected {
		return nil, "Подключи профиль перед проверкой."
	}
	if p.ID == core.General && !latency {
		ctx = context.WithValue(ctx, manualDirectCheck{}, true)
	}
	sites := p.AccessChecks
	if len(sites) == 0 && p.ID == core.General && latency {
		sites = append(sites, accessSite{URL: "https://www.gstatic.com/generate_204"})
	}
	if len(sites) == 0 {
		b.mu.Lock()
		b.latency[p.ID] = object{"reason": "no_target"}
		b.mu.Unlock()
		return nil, "Добавь сайт во вкладке «Проверка доступа»."
	}
	if cid != "" {
		var target []accessSite
		for _, site := range sites {
			if site.ID == cid {
				target = append(target, site)
			}
		}
		if len(target) == 0 {
			return nil, "Список проверок изменился."
		}
		sites = target
	}
	checked, available, partial := 0, 0, 0
	var failures []siteResult
	var first int64
	at := milliseconds()
	dial := sitecheck.Pinned(k, p.ID, st.SessionID)
	var reports []sitecheck.Report
	if !latency {
		b.mu.Lock()
		for _, site := range sites {
			b.access[p.ID+":"+site.ID] = object{"status": "checking", "url": site.URL, "startedAt": at, "mode": site.Mode, "service": site.Service}
		}
		b.mu.Unlock()
		reports = sitecheck.Run(ctx, sites, dial, sitecheck.Options{Full: true, Route: sitecheck.Routes(k, p.ID)})
		defer func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			for _, site := range sites {
				key := p.ID + ":" + site.ID
				if v := b.access[key]; v["startedAt"] == at && v["status"] == "checking" {
					delete(b.access, key)
				}
			}
		}()
	}
	for i, site := range sites {
		var report sitecheck.Report
		if latency {
			report = sitecheck.Probe(ctx, site, dial, sitecheck.Options{})
		} else {
			report = reports[i]
		}
		sample := sampleFor(site, report, at)
		elapsed, ok := sample.ms, sample.ok
		b.mu.Lock()
		live, current := b.status(p.ID)
		if ctx.Err() != nil || live != k || current.SessionID != st.SessionID || current.State != core.Connected {
			b.mu.Unlock()
			return nil, "Подключение изменилось во время проверки."
		}
		now := milliseconds()
		checked++
		if sample.report.State == sitecheck.Partial || sample.report.State == sitecheck.Unverified {
			partial++
		}
		if ok {
			if available == 0 {
				first = elapsed
			}
			available++
		}
		if !latency || !fresh(b.access[p.ID+":"+site.ID]) {
			b.publishAccess(p.ID, []siteResult{sample})
		}
		if sample.report.Blocks() && p.Type == "subscription" {
			failures = append(failures, sample)
			delete(b.measured, p.ID)
		}
		if latency || p.Type == "openvpn" {
			if ok {
				b.latency[p.ID] = object{"status": "done", "fresh": true, "latency": elapsed, "validUntil": now + 60000}
			} else if available == 0 {
				b.latency[p.ID] = object{"status": "error", "reason": "request_failed"}
			}
		}
		b.mu.Unlock()
		if latency && ok {
			break
		}
	}
	if len(failures) > 0 {
		b.mu.Lock()
		b.recordActiveFailure(p, st, failures)
		b.mu.Unlock()
	}
	result := object{"checkedCount": checked, "availableCount": available}
	if available == 0 && partial > 0 && !latency {
		result["partialCount"] = partial
		return result, ""
	}
	if available == 0 {
		if ctx.Err() == nil && link != nil {
			if msg := uplinkMessage(b.a.recheck(link)); msg != "" {
				return result, msg
			}
		}
		return result, "Нет ответивших сайтов."
	}
	result["latencyMs"] = first
	return result, ""
}
