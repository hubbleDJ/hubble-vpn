package core

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Core is safe to share across callers. The lock protects publication of
// routing decisions, not probing, authentication or driver I/O.
type Core struct {
	selectionPlan
	ipMode         string
	blockOnFailure bool
	mu             sync.RWMutex
	order          []*profile
	profiles       map[string]*profile
	block          []matcher
	direct         *egress
	nextID         uint64
	closed         bool
	wg             sync.WaitGroup
	closeOnce      sync.Once
	closeErr       error
}

type profile struct {
	id             string
	auto           bool
	nodes          []Node
	rules          []matcher
	active         *egress
	pending        *attempt
	lastError      string
	accessRejected int
	lastSuccess    string
	cursor         recoveryCursor
	// Scoped to the profile. Another profile can require different sites.
	quarantine map[string]time.Time
	accessLost uint64
}

type attempt struct {
	id             uint64
	cancel         context.CancelFunc
	checks         CandidateChecks
	parallel       bool
	accessRejected int
	fast           bool
	progress       atomic.Pointer[SelectionProgress]
	report         func(SelectionProgress)
}

func New(cfg Config, drivers map[string]Driver, direct Dialer) (*Core, error) {
	switch cfg.IPMode {
	case "", "auto", "ipv4", "ipv6":
	default:
		return nil, ErrConfig
	}
	if cfg.ParallelProbes < 0 || cfg.ProbeTimeout < 0 || cfg.RankTimeout < 0 || cfg.OpenTimeout < 0 || cfg.MaxLatency < 0 {
		return nil, errors.New("invalid connection limits")
	}
	if cfg.ParallelProbes == 0 {
		cfg.ParallelProbes = 8
	}
	if cfg.MaxLatency == 0 {
		cfg.MaxLatency = 300 * time.Millisecond
	}
	if cfg.ProbeTimeout == 0 {
		cfg.ProbeTimeout = 5 * time.Second
	}
	if cfg.OpenTimeout == 0 {
		cfg.OpenTimeout = 30 * time.Second
	}
	block, err := compile(cfg.Block, true)
	if err != nil {
		return nil, fmt.Errorf("general: %w", err)
	}
	c := &Core{
		ipMode: cfg.IPMode, blockOnFailure: cfg.BlockOnFailure,
		profiles: make(map[string]*profile), block: block,
		selectionPlan: selectionPlan{drivers: maps.Clone(drivers),
			probes: &probePool{limit: cfg.ParallelProbes}, maxLatency: cfg.MaxLatency,
			probeTimeout: cfg.ProbeTimeout, rankTimeout: cfg.RankTimeout, openTimeout: cfg.OpenTimeout},
	}
	c.shared = make(map[probeKey]*sharedProbe)
	for i, spec := range cfg.Profiles {
		spec = ApplyPolicy(spec)
		for _, n := range spec.Nodes {
			if n.Family == "cstp" && (len(spec.Nodes) != 1 || n.Archive || spec.AutoConnect) {
				return nil, ErrConfig
			}
		}
		if strings.TrimSpace(spec.ID) == "" || spec.ID == General || c.profiles[spec.ID] != nil {
			return nil, fmt.Errorf("invalid or duplicate profile %d", i+1)
		}
		seen := make(map[string]bool)
		for j, n := range spec.Nodes {
			if strings.TrimSpace(n.ID) == "" || seen[n.ID] || strings.TrimSpace(n.Protocol) == "" {
				return nil, fmt.Errorf("profile %d: invalid or duplicate node %d", i+1, j+1)
			}
			seen[n.ID] = true
			if n.SharedProbe && !n.Disabled {
				key := probeKey{n.Protocol, n.ID}
				// Even a single binding may overlap a manual library probe.
				c.shared[key] = &sharedProbe{}
			}
		}
		rules, err := compile(spec.Rules, false)
		if err != nil {
			return nil, fmt.Errorf("profile %d: %w", i+1, err)
		}
		p := &profile{id: spec.ID, auto: spec.AutoConnect, nodes: slices.Clone(spec.Nodes), rules: rules}
		c.order = append(c.order, p)
		c.profiles[p.id] = p
	}
	if direct != nil {
		c.direct = newEgress(0, candidate{}, direct, nil)
	}
	return c, nil
}

// Start restores opted-in profiles concurrently. saved is supplied by the
// platform, so the core never has to open a shared credentials directory.
// A failure in one profile has no effect on others.
func (c *Core) Start(ctx context.Context, saved map[string]string) map[string]error {
	var wg sync.WaitGroup
	var mu sync.Mutex
	failures := make(map[string]error)
	c.mu.RLock()
	var ids []string
	for _, p := range c.order {
		if p.auto {
			ids = append(ids, p.id)
		}
	}
	c.mu.RUnlock()
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.Restore(ctx, id, saved[id]); err != nil {
				mu.Lock()
				failures[id] = err
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return failures
}

// LastSuccessful returns a fresh map containing only successfully opened
// profile/node pairs. The caller chooses how to persist it between starts.
func (c *Core) LastSuccessful() map[string]string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]string)
	for _, p := range c.order {
		if p.lastSuccess != "" {
			out[p.id] = p.lastSuccess
		}
	}
	return out
}

func (c *Core) Connect(ctx context.Context, id string) error {
	return c.Select(ctx, id, Selection{})
}

// Restore tries a saved node only for the requested profile. It never
// schedules other auto-connect profiles as a side effect.
func (c *Core) Restore(ctx context.Context, id, savedNode string) error {
	return c.Select(ctx, id, Selection{SavedNode: savedNode})
}

// Reconnect keeps the old egress until a new one is ready. A failed
// replacement leaves its predecessor in service.
func (c *Core) Reconnect(ctx context.Context, id string) error {
	return c.Select(ctx, id, Selection{Reconnect: true})
}

// Select keeps the current session active until the replacement passes Check.
func (c *Core) Select(ctx context.Context, id string, opts Selection) error {
	return c.connect(ctx, id, opts, 0, nil, 0)
}

// Replace switches a measured profile only if the session that was checked is still active.
// A rejected candidate is reported to the caller, not as a failure of that session.
func (c *Core) Replace(ctx context.Context, id string, session uint64, node string) error {
	return c.ReplaceChecked(ctx, id, session, node, 0, nil)
}

// ReplaceChecked never falls through to an unverified, unranked alternative.
func (c *Core) ReplaceChecked(ctx context.Context, id string, session uint64, node string, limit time.Duration, check SessionCheck) error {
	if session == 0 || node == "" {
		return ErrUnknown
	}
	return c.connect(ctx, id, Selection{Reconnect: true, Check: check}, session, []string{node}, limit)
}

// ReplaceRanked considers only the supplied nodes, in order, while keeping
// the original session active. One pending attempt owns the entire batch.
func (c *Core) ReplaceRanked(ctx context.Context, id string, session uint64, nodes []string, limit time.Duration, checks CandidateChecks) error {
	if session == 0 || len(nodes) == 0 {
		return ErrUnknown
	}
	return c.connect(ctx, id, Selection{Reconnect: true, Candidates: checks}, session, nodes, limit)
}

// Failover races independent proxy sessions after a failed health check.
// A stale check cannot replace a different session or undo a disconnect.
func (c *Core) Failover(ctx context.Context, id string, session uint64, checks CandidateChecks) error {
	if session == 0 || checks.Verify == nil {
		return ErrUnknown
	}
	return c.connect(ctx, id, Selection{Reconnect: true, FirstReady: true, Candidates: checks}, session, nil, 0)
}

func (c *Core) connect(ctx context.Context, id string, opts Selection, session uint64, ranked []string, limit time.Duration) error {
	checks := opts.Candidates
	if opts.Check != nil {
		if checks.Verify != nil {
			return ErrConfig
		}
		checks.Verify = func(ctx context.Context, _ Node, d Dialer) bool { return opts.Check(ctx, d) }
	}
	c.mu.Lock()
	p := c.profiles[id]
	switch {
	case c.closed:
		c.mu.Unlock()
		return ErrClosed
	case p == nil:
		c.mu.Unlock()
		return ErrUnknown
	case opts.RetryFailed && (p.active != nil || p.lastError == "" || ctx.Err() != nil):
		c.mu.Unlock()
		return ErrLost
	case session != 0 && (p.active == nil || p.active.id != session):
		c.mu.Unlock()
		return ErrLost
	case p.pending != nil:
		c.mu.Unlock()
		return ErrBusy
	case p.active != nil && !opts.Reconnect:
		c.mu.Unlock()
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.nextID++
	a := &attempt{id: c.nextID, cancel: cancel, checks: checks, parallel: opts.Candidates.Verify != nil}
	a.fast = opts.FirstReady && a.parallel && (p.active == nil || session != 0)
	plan, spec := c.selectionPlan, &profile{id: p.id, nodes: p.nodes}
	waitingForRetest := false
	if len(p.quarantine) != 0 {
		// Never mutate configured nodes or a concurrent probe snapshot.
		spec.nodes = slices.Clone(p.nodes)
		now := time.Now()
		var quarantined, available bool
		for i, n := range spec.nodes {
			if n.Disabled || plan.drivers[n.Protocol] == nil {
				continue
			}
			if until, found := p.quarantine[n.ID]; found && (now.Before(until) || checks.Verify == nil) {
				spec.nodes[i].Disabled = true
				quarantined = true
			} else {
				available = true
			}
		}
		// If only forbidden protocols remain, ErrPolicy would permanently
		// stop automatic recovery even after the quarantine expires.
		waitingForRetest = quarantined && !available
	}
	var current Node
	if p.active != nil {
		current = p.active.choice.node
	}
	if a.fast && (session != 0 || p.lastError != "" && opts.SavedNode == "") {
		spec.lastSuccess, spec.cursor = p.lastSuccess, p.cursor
	}
	if opts.FirstReady && a.parallel {
		a.report = func(s SelectionProgress) {
			a.progress.Store(&s)
			if opts.Progress != nil {
				opts.Progress(s)
			}
		}
	}
	p.pending = a
	// Keep failed routes blocked if reconfiguration cancels a recovery.
	if !opts.RetryFailed {
		p.lastError = ""
	}
	c.wg.Add(1)
	c.mu.Unlock()
	defer c.wg.Done()

	var e *egress
	var err error
	if waitingForRetest {
		err = ErrAccess
	} else if !a.fast && session != 0 {
		var choices []candidate
		for _, node := range ranked {
			for _, n := range spec.nodes {
				// A latency-only upgrade must not demote the active protocol.
				// Failover re-evaluates all eligible groups independently.
				if opts.Candidates.Verify != nil && current.ID != "" && current.Archive == n.Archive && n.Group > current.Group {
					continue
				}
				if n.ID == node && !n.Disabled && plan.drivers[n.Protocol] != nil {
					choices = append(choices, candidate{node: n})
					break
				}
			}
		}
		slices.SortStableFunc(choices, func(l, r candidate) int {
			if l.node.Archive != r.node.Archive {
				if l.node.Archive {
					return 1
				}
				return -1
			}
			return l.node.Group - r.node.Group
		})
		err = ErrNoServers
		for len(choices) > 0 {
			end := 1
			for end < len(choices) && choices[end].node.Group == choices[0].node.Group && choices[end].node.Archive == choices[0].node.Archive {
				end++
			}
			e, err = plan.tryRanked(ctx, spec, a, choices[:end], limit, nil)
			if err == nil || err == ErrAuth || ctx.Err() != nil {
				break
			}
			choices = choices[end:]
		}
	} else {
		// With a live session, retain ranked replacement, but reserve
		// time for opening the replacement even on a large catalog.
		if a.report != nil {
			if plan.rankTimeout == 0 || plan.rankTimeout > 14*time.Second {
				plan.rankTimeout = 14 * time.Second
			}
			var stop context.CancelFunc
			ctx, stop = context.WithTimeout(ctx, 45*time.Second)
			defer stop()
		}
		e, err = plan.selectTiered(ctx, spec, a, opts)
	}
	c.mu.Lock()
	// A cancelled driver may finish after a subsequent successful connect.
	// It must never publish over (or tear down) the new session.
	if p.pending != a || c.closed {
		c.mu.Unlock()
		if e != nil {
			_ = e.close()
		}
		return context.Canceled
	}
	p.pending = nil
	// A healthy latency upgrade should not lose already working preferred
	// services. Recovery and explicit user reconnects must remain possible.
	if err == nil && e != nil && session != 0 && !a.fast && p.active != nil &&
		p.active.preferredTotal == e.preferredTotal && p.active.preference > e.preference {
		err = ErrAccess
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	} else if err == nil {
		select {
		case <-e.done:
			err = ErrLost
		default:
		}
	}
	if err != nil {
		if a.fast && !errors.Is(err, context.Canceled) {
			p.cursor = spec.cursor
		}
		// A targeted Replace must also preserve ErrLost if watch observed
		// the original connection disappearing during the attempt.
		if session == 0 && !errors.Is(err, context.Canceled) {
			p.lastError = err.Error()
			p.accessRejected = a.accessRejected
		}
		c.mu.Unlock()
		if e != nil {
			_ = e.close()
		}
		return err
	}
	old := p.active
	// Do not immediately optimize back to the just-failed server.
	e.firstReady = a.fast && spec.lastSuccess == ""
	p.cursor = recoveryCursor{}
	p.active = e
	p.accessLost = 0
	delete(p.quarantine, e.choice.node.ID)
	p.lastError = ""
	p.accessRejected = 0
	p.lastSuccess = e.choice.node.ID
	if e.done != nil {
		c.wg.Add(1)
		go c.watch(p, e)
	}
	c.mu.Unlock()
	if old != nil {
		return release(old)
	}
	return nil
}

// ObservePreference refreshes the baseline only for the measured live session.
func (c *Core) ObservePreference(id string, session uint64, score, total int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.profiles[id]; p != nil && p.active != nil && p.active.id == session && score >= 0 && score <= total {
		p.active.preference, p.active.preferredTotal = score, total
	}
}

func (c *Core) watch(p *profile, e *egress) {
	defer c.wg.Done()
	select {
	case <-e.ctx.Done():
		return
	case <-e.done:
	}
	c.mu.Lock()
	if p.active != e {
		c.mu.Unlock()
		return
	}
	p.active = nil
	p.lastError = ErrLost.Error()
	c.mu.Unlock()
	_ = e.close()
}

func release(e *egress) error {
	if e != nil && e.close() != nil {
		return ErrCleanup
	}
	return nil
}

func (p *profile) detach() *egress {
	if p.pending != nil {
		p.pending.cancel()
		p.pending = nil
	}
	old := p.active
	p.active = nil
	p.cursor = recoveryCursor{}
	p.lastError = ""
	return old
}

func (c *Core) Disconnect(id string) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	p := c.profiles[id]
	if p == nil {
		c.mu.Unlock()
		return ErrUnknown
	}
	old := p.detach()
	c.wg.Add(1)
	c.mu.Unlock()
	defer c.wg.Done()
	return release(old)
}

// Close cancels pending operations and waits for drivers and session monitors.
// No network state is shared with another Core instance.
func (c *Core) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		var live []*egress
		if c.direct != nil {
			live = append(live, c.direct)
		}
		c.direct = nil
		for _, p := range c.order {
			if e := p.detach(); e != nil {
				live = append(live, e)
			}
		}
		c.mu.Unlock()
		results := make(chan error, len(live))
		for _, e := range live {
			go func() { results <- release(e) }()
		}
		for range live {
			if err := <-results; err != nil {
				c.closeErr = err
			}
		}
		c.wg.Wait()
	})
	return c.closeErr
}

func (c *Core) Status(id string) (Status, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return Status{}, ErrClosed
	}
	s := Status{ProfileID: id, State: Idle}
	e := c.direct
	if id != General {
		p := c.profiles[id]
		if p == nil {
			return Status{}, ErrUnknown
		}
		e = p.active
		s.LastError = p.lastError
		if p.pending != nil {
			if progress := p.pending.progress.Load(); progress != nil {
				s.Progress = *progress
			}
		}
		switch {
		case p.pending != nil && e != nil:
			s.State = Reconnecting
		case p.pending != nil:
			s.State = Connecting
		case e != nil:
			s.State = Connected
		case p.lastError != "":
			s.State = Failed
			if p.lastError == context.DeadlineExceeded.Error() || p.lastError == ErrAccess.Error() {
				s.AccessRejected = p.accessRejected
			}
		}
	} else if e != nil {
		s.State = Connected
		s.Protocol = string(Direct)
	}
	if e != nil {
		s.Received, s.Sent = e.rx.Load(), e.tx.Load()
		if id != General {
			s.SessionID = e.id
			s.ConnectedAt = e.since
			s.FirstReady = e.firstReady
			s.NodeID = e.choice.node.ID
			s.Archive = e.choice.node.Archive
			s.Protocol = e.choice.node.Protocol
			s.Latency = e.choice.latency
			s.Measured = e.choice.measured
		}
	}
	return s, nil
}
