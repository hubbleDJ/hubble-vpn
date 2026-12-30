package desktop

import (
	"context"
	"strings"
	"time"

	"hvpn/core"
)

func (b *board) busy(prefix, id string) bool {
	for key := range b.jobs {
		fields := strings.SplitN(key, ":", 3)
		if strings.HasPrefix(fields[0], prefix) && (id == "" || id == fields[1]) {
			return true
		}
	}
	return false
}

// Caller holds b.mu. Only failed subscription attempts back off. Neither
// an old successful connection nor a stopped profile should retain a timer.
func (b *board) clearRetry(id string) {
	delete(b.retry, id)
	delete(b.retryDelay, id)
}

func (b *board) scheduleRetry(p profile, delay time.Duration) {
	if p.Type == "subscription" {
		if !b.wanted[p.ID] {
			return
		}
		delay = core.RetryDelay(b.retryDelay[p.ID])
		b.retryDelay[p.ID] = delay
	}
	b.retry[p.ID] = time.Now().Add(delay)
}

func (b *board) resetNetworkRetry() {
	b.probeAfter = time.Time{}
	b.probeDelay = 0
}

// Called with b.mu held by the only scheduler. While offline, never install
// a TUN just to test connectivity. Stop cancels the probe like any other job.
func (b *board) resumeNetwork() {
	if len(b.wanted) == 0 || b.problem != "" || b.busy("stop-routing", "") || time.Now().Before(b.probeAfter) {
		return
	}
	a := b.a
	a.mu.Lock()
	epoch, check, cause := a.linkEpoch, a.checkUplink, a.rollback
	a.mu.Unlock()
	if cause == nil || check == nil {
		return
	}
	const task = "network-probe::::"
	ctx, cancel := context.WithTimeout(b.ctx, 7*time.Second)
	b.jobs[task] = cancel
	b.mu.Unlock()
	err := check(ctx)
	b.mu.Lock()
	delete(b.jobs, task)
	defer cancel()
	a.mu.Lock()
	defer a.mu.Unlock()
	if b.ctx.Err() != nil || ctx.Err() == context.Canceled || epoch != a.linkEpoch ||
		a.tun != nil || a.rollback == nil || len(b.wanted) == 0 || b.problem != "" {
		return
	}
	// Bound preflight traffic and repeated failed capture attempts. The
	// next successful start resets the delay for a future interruption.
	maxDelay := 16 * time.Second
	if cause == errDNSPriority || cause == errConflict {
		maxDelay = time.Minute
	}
	b.probeDelay = min(maxDelay, max(2*time.Second, 2*b.probeDelay))
	b.probeAfter = time.Now().Add(b.probeDelay)
	if err != nil || ctx.Err() != nil {
		return
	}
	a.rollback = nil
	a.issue = ""
	for id := range b.wanted {
		b.clearRetry(id)
		delete(b.measured, id)
	}
}

// Caller holds b.mu. A login prompt must not delay the other profiles.
func (b *board) startWanted(p profile, restore bool) bool {
	if b.needsAuth(p.ID) {
		b.waitAuth[p.ID] = true
		delete(b.wanted, p.ID)
		return false
	}
	if _, msg := b.submit(commandData{Action: "reconnect-profile", ProfileID: p.ID, restore: restore}, true); msg != "" {
		b.scheduleRetry(p, 30*time.Second)
		return false
	}
	return true
}

func (b *board) maintain() {
	timer := time.NewTicker(2 * time.Second)
	defer timer.Stop()
	startup := b.activated()
	var refreshed, geoAttempt time.Time
	for {
		b.mu.Lock()
		if b.ctx.Err() != nil {
			b.mu.Unlock()
			return
		}
		b.resumeNetwork()
		if b.ctx.Err() != nil {
			b.mu.Unlock()
			return
		}
		// An explicit first start can itself have been interrupted. Only a
		// successful takeover arms the next application launch.
		if (b.activated() || len(b.wanted) > 0) && len(b.pub.State) > 0 {
			now := time.Now()
			settings := b.pub.prefs.Settings
			b.a.mu.Lock()
			link, mode := b.a.tun, b.a.mode
			active := link != nil
			paused := b.a.rollback != nil
			b.a.mu.Unlock()
			first := startup
			if (startup || b.wanted[core.General]) && !b.busy("stop-routing", "") && !b.busy("start-routing", "") {
				identity, online := b.sampleNetwork()
				b.reconcileNetwork(identity, online, startup)
			}
			if startup {
				for _, p := range b.pub.prefs.Profiles {
					if p.AutoConnect {
						if b.pausedByNetwork(p.ID) {
							// Keep observing the physical network even if the only VPN is paused.
							b.wanted[core.General] = true
						} else {
							b.wanted[p.ID] = true
						}
					}
				}
				startup = false
			}
			connecting := false
			for _, p := range b.pub.prefs.Profiles {
				id := p.ID
				k, st := b.status(id)
				if active && !paused && k != nil && (st.State == core.Connected || st.State == core.Reconnecting && st.SessionID != 0) {
					b.monitorExit(k, link, mode, id, st, now)
				} else {
					b.forgetExit(id)
				}
				if id == core.General && !paused && !active && b.wanted[id] && now.After(b.retry[id]) && !b.busy("stop-routing", "") && !b.busy("start-routing", "") {
					b.retry[id] = now.Add(30 * time.Second)
					b.submit(commandData{Action: "start-routing", ProfileID: core.General}, true)
					connecting = true
				}
				if id != core.General {
					b.remember(id, "engine_lost")
					if st.State == core.Connecting || b.busy("connect", id) || b.busy("reconnect", id) || b.busy("auth", id) {
						connecting = true
						continue
					}
					if !paused && b.wanted[id] && st.SessionID == 0 && !now.Before(b.retry[id]) && !b.busy("disconnect", id) && !b.busy("stop-routing", "") {
						if b.startWanted(p, first) {
							connecting = true
						}
					}
				}
				if !active || st.State != core.Connected || b.busy("ping-", id) || b.busy("check-access", id) {
					continue
				}
				interval := time.Duration(settings.PingIntervalSeconds) * time.Second
				if p.Type != "subscription" {
					interval = min(45*time.Second, interval)
				}
				if now.Sub(b.measured[id]) < interval || b.retryDelay[id] > 0 && now.Before(b.retry[id]) {
					continue
				}
				if p.Type == "subscription" && !b.measured[id].IsZero() && b.busy("refresh-", id) {
					continue
				}
				b.measured[id] = now
				b.submit(commandData{Action: "ping-profile", ProfileID: id}, true)
			}
			// First restore saved successes. Download subscriptions only after the
			// initial attempts have settled, and schedule the next batch from there.
			if !paused && !connecting && !b.busy("refresh-", "") && now.Sub(refreshed) >= time.Duration(settings.SubscriptionRefreshMinutes)*time.Minute {
				seen := map[string]bool{}
				for _, p := range b.pub.prefs.Profiles {
					ids := map[string]bool{}
					for _, c := range p.Configs {
						if c.Kind == "url" && c.Enabled && c.SourceConfigured && !seen[c.SourceID] {
							ids[c.ID] = true
							if c.SourceID != "" {
								seen[c.SourceID] = true
							}
						}
					}
					if len(ids) > 0 {
						b.submit(commandData{Action: "refresh-profile", ProfileID: p.ID, refreshIDs: ids}, true)
					}
				}
				refreshed = now
			}
			due, _ := b.pub.Geo["nextCheckAt"].(float64)
			if !paused && !connecting && now.UnixMilli() >= int64(due) && now.Sub(geoAttempt) > 15*time.Minute && !b.busy("refresh-geodata", "") {
				geoAttempt = now
				b.submit(commandData{Action: "refresh-geodata"}, true)
			}
		}
		b.mu.Unlock()
		select {
		case <-timer.C:
		case <-b.ctx.Done():
			return
		}
	}
}
func (b *board) needsAuth(id string) bool {
	b.a.mu.Lock()
	defer b.a.mu.Unlock()
	for _, row := range b.a.meta {
		if row.ID == id {
			return row.NeedsLogin
		}
	}
	return false
}
