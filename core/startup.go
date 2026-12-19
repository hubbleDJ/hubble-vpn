package core

import (
	"context"
	"sort"
	"time"
)

// First connection only. A healthy session is usable immediately, even
// above the preferred latency. The platform reviews it in the background.
// A replacement of an existing session still uses ordered, checked selection.
func (c *selectionPlan) firstReady(parent context.Context, p *profile, a *attempt, opts Selection) (*egress, error) {
	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	defer cancel()
	var primary, reserve []Node
	for _, n := range p.nodes {
		if n.Disabled || c.drivers[n.Protocol] == nil {
			continue
		}
		if n.Archive && n.ID != opts.SavedNode {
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
	var progress SelectionProgress
	progress.Total = len(primary) + len(reserve)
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
	archiveDelay := time.After(12 * time.Second)
	active, primaryActive := 0, 0
	useReserve := true
	last := ErrNoServers
	denied := false
	var winner *egress
	var headStart <-chan time.Time
	for {
		for active < width && ctx.Err() == nil && headStart == nil {
			var n Node
			overdue := archiveDelay == nil
			switch {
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
				winner = r.e
				cancel()
				continue
			}
		}
		last = r.err
		denied = denied || r.err == ErrAccess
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
