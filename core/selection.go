package core

import (
	"context"
	"errors"
	"slices"
	"sort"
	"sync"
	"time"
)

// An attempt captures a single catalogue generation, including its drivers.
// Reloading priorities cannot mix credentials from two different generations.
type selectionPlan struct {
	drivers                                            map[string]Driver
	maxLatency, probeTimeout, rankTimeout, openTimeout time.Duration
	probes                                             *probePool
	shared                                             map[probeKey]*sharedProbe
}

type candidate struct {
	node     Node
	latency  time.Duration
	measured bool
}

func (c *selectionPlan) probeOne(ctx context.Context, t Target) (time.Duration, error) {
	if err := c.probes.acquire(ctx); err != nil {
		return 0, err
	}
	defer c.probes.release()
	ctx, cancel := context.WithTimeout(ctx, c.probeTimeout)
	defer cancel()
	latency, err := c.drivers[t.Node.Protocol].Probe(ctx, t)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	return latency, err
}

// Keep configuration order only for exact ties, including unmeasured OpenVPN.
func (c *selectionPlan) rank(ctx context.Context, p *profile, a *attempt, archive bool, skip string) ([]candidate, error) {
	pool := make([]Node, 0, len(p.nodes))
	for _, n := range p.nodes {
		if !n.Disabled && n.Archive == archive && n.ID != skip && c.drivers[n.Protocol] != nil {
			pool = append(pool, n)
		}
	}
	if a.report != nil && len(pool) > 0 {
		stage := "primary"
		if archive {
			stage = "archive"
		}
		a.report(SelectionProgress{Stage: stage, Total: len(pool)})
	}
	if c.rankTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.rankTimeout)
		defer cancel()
		sort.SliceStable(pool, func(i, j int) bool { return pool[i].Priority > pool[j].Priority })
	}
	results := make([]candidate, len(pool))
	problems := make([]error, len(pool))
	var wg sync.WaitGroup
	// Bound both workers per profile and total probes across profiles.
	jobs := make(chan int)
	for range min(len(pool), c.probes.width()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					continue
				}
				n := pool[i]
				latency, err := c.probe(ctx, Target{ProfileID: p.id, Attempt: a.id, Node: n})
				if err == nil && latency >= 0 {
					results[i] = candidate{n, latency, true}
				} else if errors.Is(err, ErrUnmeasured) {
					results[i] = candidate{node: n}
				} else if a.report != nil && ctx.Err() == nil {
					problems[i] = safeOpenError(err)
				} else if errors.Is(err, ErrBinding) {
					problems[i] = ErrBinding
				} else if errors.Is(err, ErrEngine) {
					problems[i] = ErrEngine
				} else if errors.Is(err, ErrConfig) {
					problems[i] = ErrConfig
				}
			}
		}()
	}
	for i := range pool {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	if a.report != nil && a.checks.Rejected != nil {
		for i, problem := range problems {
			if problem != nil {
				a.checks.Rejected(pool[i], problem)
			}
		}
	}
	available := results[:0]
	for _, r := range results {
		if r.node.ID != "" {
			available = append(available, r)
		}
	}
	sort.SliceStable(available, func(i, j int) bool {
		a, b := available[i], available[j]
		goodA, goodB := a.measured && a.latency <= c.maxLatency, b.measured && b.latency <= c.maxLatency
		if goodA != goodB {
			return goodA
		}
		if a.node.Priority != b.node.Priority {
			return a.node.Priority > b.node.Priority
		}
		return a.measured && (!b.measured || a.latency < b.latency)
	})
	if len(available) == 0 {
		for _, problem := range problems {
			if problem != nil {
				return nil, problem
			}
		}
	}
	return available, nil
}

func (c *selectionPlan) open(ctx context.Context, p *profile, a *attempt, choice *candidate, limit time.Duration) (*egress, error) {
	// Include fast-start hints in the shared budget. Never queue interactive
	// authentication behind subscription probes.
	if a.parallel {
		if err := c.probes.acquire(ctx); err != nil {
			return nil, err
		}
		defer c.probes.release()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.openTimeout)
	defer cancel()
	node := choice.node
	target := Target{ProfileID: p.id, Attempt: a.id, Node: node}
	opening := ctx
	if a.fast {
		var end context.CancelFunc
		opening, end = context.WithTimeout(ctx, c.probeTimeout)
		defer end()
	}
	s, err := c.drivers[node.Protocol].Open(opening, target)
	if opening.Err() != nil {
		err = opening.Err()
	}
	if measured, ok := s.(MeasuredSession); err == nil && ok {
		if latency := measured.OpeningLatency(); latency >= 0 {
			choice.measured, choice.latency = true, latency
			if limit > 0 && latency > limit {
				err = ErrLatency
			}
		}
	}
	if err == nil && ctx.Err() == nil && s != nil && a.checks.Verify != nil && !a.checks.Verify(ctx, node, s) {
		err = ErrAccess
	}
	if err == nil && ctx.Err() == nil && s != nil {
		done := s.Done()
		select {
		case <-done: // transport already lost during setup
		default:
			e := newEgress(a.id, *choice, s, s)
			e.done = done
			if a.checks.Preference != nil {
				e.preference, e.preferredTotal = a.checks.Preference(node), a.checks.MaxPreference
			}
			return e, nil
		}
	}
	if s != nil {
		_ = s.Close()
	}
	if a.fast && ctx.Err() == context.DeadlineExceeded {
		return nil, context.DeadlineExceeded
	}
	return nil, safeOpenError(err)
}

func safeOpenError(err error) error {
	for _, safe := range []error{ErrAuth, ErrHostKey, ErrSSH, ErrEngine, ErrBinding, ErrConfig, ErrAccess, ErrLatency, ErrTLS, context.DeadlineExceeded} {
		if errors.Is(err, safe) {
			return safe
		}
	}
	return ErrOpen
}

type openResult struct {
	egress *egress
	err    error
}

// Wait in rank order, not completion order. Once a winner is known, cancel
// lower-ranked checks, join every worker and release all speculative sessions.
func (c *selectionPlan) openBatch(ctx context.Context, p *profile, a *attempt, batch []candidate, limit time.Duration) []openResult {
	results := make([]openResult, len(batch))
	if len(batch) == 1 {
		results[0].egress, results[0].err = c.open(ctx, p, a, &batch[0], limit)
		return results
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ready := make([]chan struct{}, len(batch))
	for i := range batch {
		ready[i] = make(chan struct{})
		go func() {
			defer close(ready[i])
			results[i].egress, results[i].err = c.open(ctx, p, a, &batch[i], limit)
		}()
	}
	if a.checks.Preference != nil {
		// Optional services break ties within this bounded group. Keep the
		// original rank for equal scores, and close every unselected session.
		best, score := -1, -1
		for i := range batch {
			<-ready[i]
			e := results[i].egress
			if e == nil {
				continue
			}
			select {
			case <-e.done:
				_ = e.close()
				results[i] = openResult{err: ErrOpen}
				continue
			default:
			}
			value := e.preference
			if value > score {
				score, best = value, i
			}
			if score >= a.checks.MaxPreference {
				cancel()
			}
		}
		if best >= 0 {
			for i, r := range results {
				if i != best && r.egress != nil {
					_ = r.egress.close()
				}
			}
			return []openResult{results[best]}
		}
		return results
	}
	keep := len(batch)
	for i := range batch {
		<-ready[i]
		r := results[i]
		if i >= keep {
			if r.egress != nil {
				_ = r.egress.close()
			}
			continue
		}
		if r.egress != nil {
			select {
			case <-r.egress.done:
				_ = r.egress.close()
				results[i] = openResult{err: ErrOpen}
				continue
			default:
			}
		}
		if r.egress != nil || r.err == ErrAuth {
			keep = i + 1
			cancel()
		}
	}
	return results[:keep]
}

func (c *selectionPlan) tryRanked(ctx context.Context, p *profile, a *attempt, choices []candidate, limit time.Duration, slow *[]candidate) (*egress, error) {
	lastErr := ErrNoServers
	denied := false
	if a.report != nil && len(choices) > 0 {
		a.report(SelectionProgress{Stage: "access", Total: len(choices)})
	}
	for len(choices) > 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		width := 1
		if a.parallel {
			width = min(len(choices), c.probes.width())
		}
		batch := choices[:width]
		choices = choices[width:]
		for i, r := range c.openBatch(ctx, p, a, batch, limit) {
			if r.egress != nil || r.err == ErrAuth {
				return r.egress, r.err
			}
			if ctx.Err() != nil {
				continue
			}
			if r.err == ErrLatency && slow != nil {
				*slow = append(*slow, batch[i])
			}
			if a.checks.Rejected != nil {
				a.checks.Rejected(batch[i].node, r.err)
			}
			denied = denied || r.err == ErrAccess
			lastErr = r.err
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if denied {
		return nil, ErrAccess
	}
	return nil, lastErr
}

// A saved node is tried once without waiting for the catalog. An unsuccessful
// startup falls back to fresh probes. Disabled or removed nodes are never used.
func (c *selectionPlan) establish(ctx context.Context, p *profile, a *attempt, saved string) (*egress, error) {
	lastErr := ErrNoServers
	for _, n := range p.nodes {
		if n.Disabled {
			continue
		}
		if c.drivers[n.Protocol] != nil {
			lastErr = ErrNoServers
			break
		}
		lastErr = ErrProtocol
	}
	var slow []candidate
	denied := false
	if saved != "" {
		for _, node := range p.nodes {
			if !node.Disabled && node.ID == saved && c.drivers[node.Protocol] != nil {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				choice := candidate{node: node}
				e, err := c.open(ctx, p, a, &choice, c.maxLatency)
				if errors.Is(err, ErrLatency) {
					slow = append(slow, choice)
				}
				if err == nil || errors.Is(err, ErrAuth) {
					return e, err
				}
				denied = err == ErrAccess
				if a.checks.Rejected != nil && ctx.Err() == nil {
					a.checks.Rejected(node, err)
				}
				lastErr = err
				break
			}
		}
	}
	// Try qualifying primaries before spending any time on the archive.
	// Slow servers are a last resort if neither pool has a usable fast one.
	try := func(choices []candidate, deferSlow bool) (*egress, error) {
		var limit time.Duration
		if deferSlow {
			limit = c.maxLatency
			fast := choices[:0]
			for _, choice := range choices {
				if choice.measured && choice.latency > limit {
					slow = append(slow, choice)
				} else {
					fast = append(fast, choice)
				}
			}
			choices = fast
		}
		if len(choices) == 0 {
			return nil, nil
		}
		e, err := c.tryRanked(ctx, p, a, choices, limit, &slow)
		if e != nil || err == ErrAuth || ctx.Err() != nil {
			return e, err
		}
		denied = denied || err == ErrAccess
		lastErr = err
		return nil, nil
	}
	for _, archive := range []bool{false, true} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		choices, problem := c.rank(ctx, p, a, archive, saved)
		if problem != nil {
			lastErr = problem
		}
		if e, err := try(choices, true); e != nil || err != nil {
			return e, err
		}
	}
	sort.SliceStable(slow, func(i, j int) bool {
		x, y := slow[i], slow[j]
		if x.node.Archive != y.node.Archive {
			return !x.node.Archive
		}
		if x.node.Priority != y.node.Priority {
			return x.node.Priority > y.node.Priority
		}
		return x.latency < y.latency
	})
	// Do not start an archived session alongside the last slow primary.
	cut := slices.IndexFunc(slow, func(c candidate) bool { return c.node.Archive })
	if cut < 0 {
		cut = len(slow)
	}
	for _, group := range [][]candidate{slow[:cut], slow[cut:]} {
		if e, err := try(group, false); e != nil || err != nil {
			return e, err
		}
	}
	if denied {
		return nil, ErrAccess
	}
	return nil, lastErr
}
