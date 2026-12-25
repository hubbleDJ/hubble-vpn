package sitecheck

import (
	"context"
	"net"
	"sync"
	"time"

	"hvpn/core"
)

func Run(ctx context.Context, sites []Spec, d Dial, opts Options) []Report {
	results := make([]Report, len(sites))
	var wg sync.WaitGroup
	width := min(4, len(sites))
	for worker := 0; worker < width; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := worker; i < len(sites) && ctx.Err() == nil; i += width {
				results[i] = Probe(ctx, sites[i], d, opts)
				// A challenge or missing resource is inconclusive. Retry it
				// once before rejecting a candidate. Live checks use Recover.
				if opts.Candidate && results[i].Blocks() && results[i].State == Partial {
					select {
					case <-ctx.Done():
						return
					case <-time.After(500 * time.Millisecond):
						results[i] = Probe(ctx, sites[i], d, opts)
					}
				}
			}
		}()
	}
	wg.Wait()
	return results
}

func PreferredCount(sites []Spec) int {
	n := 0
	for _, s := range sites {
		if s.Mode == Preferred {
			n++
		}
	}
	return n
}
func Score(results []Report) int {
	n := 0
	for _, r := range results {
		if r.Mode == Preferred && r.State == Pass {
			n++
		}
	}
	return n
}
func Accepted(results []Report) bool {
	for _, r := range results {
		if r.Blocks() || r.State == "" {
			return false
		}
	}
	return true
}

// Recovery needs positive evidence for the particular check that failed.
// Authentication prompts on unrelated sites remain inconclusive.
type confirmKey struct{}

func Checks(sites []Spec, full bool, save func(core.Node, []Report), reject func(core.Node, error)) core.CandidateChecks {
	var scores sync.Map
	c := core.CandidateChecks{Rejected: reject, MaxPreference: PreferredCount(sites)}
	if c.MaxPreference > 0 {
		c.Preference = func(n core.Node) int { v, _ := scores.Load(n.ID); score, _ := v.(int); return score }
	}
	c.Verify = func(ctx context.Context, n core.Node, d core.Dialer) bool {
		results := Run(ctx, sites, d.DialContext, Options{Candidate: true, Full: full})
		if ctx.Err() == context.Canceled {
			return false
		}
		if save != nil {
			save(n, results)
		}
		if c.Preference != nil {
			scores.Store(n.ID, Score(results))
		}
		if failed, ok := ctx.Value(confirmKey{}).([]Spec); ok {
			for _, bad := range failed {
				for i, s := range sites {
					if s == bad && results[i].State != Pass {
						return false
					}
				}
			}
		}
		return ctx.Err() == nil && Accepted(results)
	}
	return c
}

// Routes annotates direct fallthrough for a domain the user explicitly
// excluded. The packet routing decision itself is never changed.
func Routes(c *core.Core, id string) func(string) (core.Route, error) {
	return func(host string) (core.Route, error) {
		r, err := c.Route(host)
		if err == nil && r.Action == core.Direct && c.Ignores(id, host) {
			r.Action = core.Ignore
		}
		return r, err
	}
}

func Pinned(c *core.Core, id string, session uint64) Dial {
	return func(ctx context.Context, n, a string) (net.Conn, error) { return c.DialProfile(ctx, id, session, n, a) }
}

func blocked(results []Report) bool {
	for _, r := range results {
		if r.Blocks() {
			return true
		}
	}
	return false
}

// Confirm an application-level failure while the core tests alternatives.
// A network failure uses the existing immediate failover path. No candidate
// can commit until the pinned old session fails the second check.
func Recover(ctx context.Context, c *core.Core, st core.Status, sites []Spec, checks core.CandidateChecks, delay time.Duration) ([]Report, error) {
	ctx, stop := context.WithTimeout(ctx, 45*time.Second)
	defer stop()
	done := make(chan struct{})
	var results []Report
	var retire bool
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		results = Run(ctx, sites, Pinned(c, st.ProfileID, st.SessionID), Options{Full: true, Route: Routes(c, st.ProfileID)})
		if ctx.Err() != nil || !blocked(results) {
			stop()
			return
		}
		retire = c.ConfirmAccessFailure(st.ProfileID, st.SessionID)
	}()
	verify := checks.Verify
	checks.Verify = func(attempt context.Context, n core.Node, d core.Dialer) bool {
		if n.ID == st.NodeID || !verify(context.WithValue(attempt, confirmKey{}, sites), n, d) {
			return false
		}
		select {
		case <-done:
			return ctx.Err() == nil && blocked(results)
		case <-attempt.Done():
			return false
		}
	}
	err := c.Failover(ctx, st.ProfileID, st.SessionID, checks)
	<-done
	if retire {
		// Safe on success too: FailSession ignores superseded sessions.
		c.FailSession(st.ProfileID, st.SessionID)
	}
	return results, err
}
