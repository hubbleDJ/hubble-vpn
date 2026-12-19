package main

import (
	"context"
	"hvpn/core"
	"hvpn/internal/sitecheck"
	"time"
)

type observation struct {
	Profile, Node, Reason string
	At                    int64
	Millis                int64
	Site                  *siteCheck `json:",omitempty"`
}

func (m *monitor) record(v observation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v.At = time.Now().UnixMilli()
	if len(m.pending) >= 100 {
		m.pending = m.pending[1:]
	}
	m.pending = append(m.pending, v)
}

func (m *monitor) candidates(id string, sites []string) core.CandidateChecks {
	return trackedChecks(sites, func(r rejectedNode) {
		m.record(observation{Profile: id, Node: r.ID, Reason: r.Reason, Millis: -1, Site: r.Site})
	})
}

func (m *monitor) collect(out *response) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out.Observations, m.pending = m.pending, nil
	v := m.samples[core.General]
	if v.latency > 0 {
		out.DirectMS = v.latency.Milliseconds()
	}
	if v.exit != "" {
		out.setExit(core.General, v)
	}
}

func (out *response) setExit(id string, v sample) {
	if out.Exits == nil {
		out.Exits = map[string]string{}
		out.ExitAt = map[string]int64{}
	}
	out.Exits[id] = v.exit
	out.ExitAt[id] = v.observed
}

// Never force a review of a replacement session using an old result.
func (m *monitor) requestReview(id string, session uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.force == nil {
		m.force = map[string]uint64{}
	}
	m.force[id] = session
}
func (m *monitor) takeReview(id string, session uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := m.force[id]
	delete(m.force, id)
	return want != 0 && want == session
}

func (m *monitor) direct(ctx context.Context, d *driver, dial core.Dialer, cfg settings, sites []string) {
	var v sample
	var nextIP, nextProbe time.Time
	for ctx.Err() == nil {
		if !time.Now().Before(nextProbe) {
			check, done := context.WithTimeout(ctx, 10*time.Second)
			dt, err := measure(check, d, dial, sites)
			done()
			v.latency = dt
			event := observation{Profile: core.General, Millis: dt.Milliseconds()}
			if err != nil {
				event.Millis = -1
				event.Reason = err.Error()
			}
			m.record(event)
			nextProbe = time.Now().Add(time.Duration(cfg.PingIntervalSeconds) * time.Second)
		}
		if !cfg.DisableIPCheck && !time.Now().Before(nextIP) {
			v.exit = exitIP(ctx, dial, cfg.IPMode)
			v.observed = time.Now().UnixMilli()
			nextIP = time.Now().Add(time.Minute)
		}
		m.mu.Lock()
		m.samples[core.General] = v
		m.mu.Unlock()
		next := nextProbe
		if !cfg.DisableIPCheck && nextIP.Before(next) {
			next = nextIP
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
	}
}

func (e *engine) access(ctx context.Context, r request, out *response) error {
	sites := e.input.GeneralChecks
	var session uint64
	if r.Profile != core.General {
		st, err := e.core.Status(r.Profile)
		if err != nil || st.SessionID == 0 {
			return core.ErrLost
		}
		session = st.SessionID
		sites = e.checks(r.Profile)
	} else if e.capture == nil {
		return core.ErrLost
	}
	if r.Index != nil {
		i := *r.Index
		if i < 0 || i >= len(sites) {
			return core.ErrConfig
		}
		sites = sites[i : i+1]
	}
	if len(sites) == 0 {
		return core.ErrConfig
	}
	out.Results, out.Sites = inspect(ctx, sites, profileDialer{e.core, r.Profile, session}, sitecheck.Options{Full: true, Route: sitecheck.Routes(e.core, r.Profile)})
	if session != 0 {
		if live, err := e.core.Status(r.Profile); err != nil || live.SessionID != session {
			return core.ErrLost
		}
	}
	for _, ms := range out.Results {
		if ms < 0 && session != 0 && e.monitor != nil && ctx.Err() == nil {
			e.monitor.requestReview(r.Profile, session)
			break
		}
	}
	return nil
}

// A full manual ping already measured the alternatives. Recheck only the
// live connection, then feed the recent probe results to the ranking pass.
type manualProbes struct {
	session uint64
	at      time.Time
	values  map[string]int64
}

func (m *monitor) offerProbes(id string, session uint64, values map[string]int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.manual == nil {
		m.manual = map[string]manualProbes{}
	}
	m.manual[id] = manualProbes{session, time.Now(), values}
}
func (m *monitor) takeProbes(id string, session uint64) map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	sample := m.manual[id]
	delete(m.manual, id)
	if sample.session == session && time.Since(sample.at) < 30*time.Second {
		return sample.values
	}
	return nil
}
