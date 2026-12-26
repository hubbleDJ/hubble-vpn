package core

import (
	"context"
	"sort"
	"time"
)

// RetryDelay is the pause after an unsuccessful subscription sweep. The
// first attempt after losing a session runs without a pause.
func RetryDelay(previous time.Duration) time.Duration {
	return min(30*time.Second, max(2*time.Second, 2*previous))
}

// Resume past a timed-out batch so a long unreachable head cannot keep
// starving the same tail on every retry.
type recoveryCursor struct{ primary, reserve int }

func resumePool(pool []Node, offset int) []Node {
	if len(pool) == 0 {
		return pool
	}
	offset %= len(pool)
	if offset == 0 {
		return pool
	}
	return append(pool[offset:len(pool):len(pool)], pool[:offset]...)
}

// If the deadline clipped the last batch, give that batch another chance
// with a full time budget. Always advance at least one node on a timeout.
func nextOffset(offset, launched, count int, timeout bool) int {
	if !timeout || count < 2 || launched == 0 {
		return 0
	}
	return (offset + max(1, launched-1)) % count
}

// Startup and failover use the first verified session. Routine optimization
// of a healthy connection still uses ordered, checked replacement.
func (c *selectionPlan) firstReady(parent context.Context, p *profile, a *attempt, opts Selection) (*egress, error) {
	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	defer cancel()
	var primary, reserve []Node
	var previous *Node
	for _, n := range p.nodes {
		if n.Disabled || c.drivers[n.Protocol] == nil {
			continue
		}
		if n.ID == p.lastSuccess {
			previous = &n
		} else if n.Archive && n.ID != opts.SavedNode {
			reserve = append(reserve, n)
		} else {
			primary = append(primary, n)
		}
	}
	for _, pool := range [][]Node{primary, reserve} {
		sort.SliceStable(pool, func(i, j int) bool {
			if pool[i].ID == opts.SavedNode || pool[j].ID == opts.SavedNode {
				return pool[i].ID == opts.SavedNode && pool[j].ID != opts.SavedNode
			}
			return pool[i].Priority > pool[j].Priority
		})
	}
	primary = resumePool(primary, p.cursor.primary)
	reserve = resumePool(reserve, p.cursor.reserve)
	primaryCount, reserveCount := len(primary), len(reserve)
	defer func() {
		timeout := ctx.Err() == context.DeadlineExceeded
		p.cursor.primary = nextOffset(p.cursor.primary, primaryCount-len(primary), primaryCount, timeout)
		p.cursor.reserve = nextOffset(p.cursor.reserve, reserveCount-len(reserve), reserveCount, timeout)
	}()
	var progress SelectionProgress
	progress.Total = len(primary) + len(reserve)
	if previous != nil {
		progress.Total++
	}
	report := func(stage string) {
		progress.Stage = stage
		a.report(progress)
	}
	// Keep the configured global limit for both checks and opens.
	width := c.probes.width()
	type result struct {
		node     Node
		checking bool
		e        *egress
		err      error
	}
	results := make(chan result, 2*width)
	launch := func(n Node) {
		// The leader's real Open also measures the transport. Publish
		// that result before access checks and keep the session private.
		slot := c.shared[probeKey{n.Protocol, n.ID}]
		var owned *measurement
		if slot != nil && n.SharedProbe {
			var err error
			owned, _, err = slot.claim(ctx, p.id)
			if err != nil && err != ErrUnmeasured {
				results <- result{node: n, err: safeOpenError(err)}
				return
			}
		}
		choice := candidate{node: n}
		publish := func(err error) {
			if owned == nil {
				return
			}
			if ctx.Err() != nil {
				err = context.Canceled
			} else if err == nil && !choice.measured {
				err = ErrUnmeasured
			}
			slot.finish(owned, choice.latency, err)
			slot.wait(ctx, owned)
			owned = nil
		}
		checks := a.checks
		checks.Verify = func(check context.Context, node Node, d Dialer) bool {
			publish(nil)
			results <- result{node: n, checking: true}
			return a.checks.Verify(check, node, d)
		}
		local := &attempt{id: a.id, checks: checks, parallel: true, fast: true}
		e, err := c.open(ctx, p, local, &choice, 0)
		publish(err)
		results <- result{node: n, e: e, err: err}
	}
	// Do not let a long list of unreachable primaries starve the reserve.
	// Once the head start expires, interleave both lists.
	delay := 12 * time.Second
	var reopen <-chan time.Time
	if previous != nil {
		// If the list is very long, the old endpoint may recover before we exhaust it.
		reopen = time.After(delay)
		delay = 2 * time.Second
	}
	archiveDelay := time.After(delay)
	active, primaryActive := 0, 0
	useReserve := true
	last := ErrNoServers
	denied := false
	var winner *egress
	var grace <-chan time.Time
	bestScore := -1
	var headStart <-chan time.Time
	for {
		for active < width && winner == nil && ctx.Err() == nil && headStart == nil {
			var n Node
			overdue := archiveDelay == nil
			switch {
			case previous != nil && (reopen == nil || active == 0 && len(primary)+len(reserve) == 0):
				n, previous = *previous, nil
			case len(reserve) > 0 && (len(primary) == 0 && primaryActive == 0 || overdue && (useReserve || len(primary) == 0)):
				n, reserve = reserve[0], reserve[1:]
				useReserve = false
			case len(primary) > 0:
				n, primary = primary[0], primary[1:]
				useReserve = true
			default:
				// With pending primaries, wait for their result before
				// opening an archive session.
				goto wait
			}
			active++
			if !n.Archive {
				primaryActive++
			}
			stage := "primary"
			if n.Archive {
				stage = "archive"
			}
			if n.ID == opts.SavedNode {
				stage = "saved"
				// Give a known-good node a brief head start, never its entire timeout.
				headStart = time.After(150 * time.Millisecond)
			}
			report(stage)
			go launch(n)
		}
	wait:
		if active == 0 {
			break
		}
		var r result
		select {
		case <-grace:
			grace = nil
			cancel()
			continue
		case <-reopen:
			reopen = nil
			continue
		case <-archiveDelay:
			archiveDelay = nil
			continue
		case <-headStart:
			headStart = nil
			continue
		case r = <-results:
		}
		if r.checking {
			if ctx.Err() == nil {
				report("access")
			}
			continue
		}
		headStart = nil
		active--
		if !r.node.Archive {
			primaryActive--
		}
		if ctx.Err() != nil {
			if r.e != nil {
				_ = r.e.close()
			}
			continue
		}
		if r.e != nil {
			select {
			case <-r.e.done:
				_ = r.e.close()
				r.err = ErrLost
			default:
				score := r.e.preference
				if winner == nil || score > bestScore {
					if winner != nil {
						_ = winner.close()
					}
					winner, bestScore = r.e, score
				} else {
					_ = r.e.close()
				}
				if score >= a.checks.MaxPreference {
					cancel()
				} else if grace == nil {
					grace = time.After(500 * time.Millisecond)
				}
				continue
			}
		}
		last = r.err
		if r.err == ErrAccess {
			denied = true
			// Keep the evidence even when the remaining candidates exhaust
			// the time budget. Do not change timeout/backoff semantics.
			a.accessRejected++
		}
		progress.Checked++
		progress.Reason = r.err.Error()
		report("rejected")
		if a.checks.Rejected != nil {
			a.checks.Rejected(r.node, r.err)
		}
		if last == ErrAuth {
			cancel()
		}
	}
	if winner != nil {
		return winner, nil
	}
	if parent.Err() != nil {
		return nil, parent.Err()
	}
	if last == ErrAuth {
		return nil, last
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if denied {
		return nil, ErrAccess
	}
	return nil, last
}
