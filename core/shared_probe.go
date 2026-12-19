package core

import (
	"context"
	"sync"
	"time"
)

type probeKey struct{ protocol, id string }

// One slot per shareable proxy in an immutable catalog generation. Only
// transport measurements are shareable. Sessions and site checks never are.
type sharedProbe struct {
	mu      sync.Mutex
	current *measurement
}

type measurement struct {
	done      chan struct{}
	cancel    context.CancelFunc
	waiters   int
	seen      map[string]bool
	completed time.Time
	latency   time.Duration
	err       error
}

// Either own a new measurement, or wait for an existing result. A repeated
// check from the same profile always refreshes a completed measurement.
func (s *sharedProbe) claim(ctx context.Context, id string) (*measurement, time.Duration, error) {
	for ctx.Err() == nil {
		s.mu.Lock()
		m := s.current
		if m == nil || !m.completed.IsZero() && (m.seen[id] || time.Since(m.completed) > 8*time.Second) {
			m = &measurement{done: make(chan struct{}), seen: map[string]bool{id: true}, waiters: 1}
			s.current = m
			s.mu.Unlock()
			return m, 0, nil
		}
		m.seen[id] = true
		m.waiters++
		s.mu.Unlock()
		dt, err := s.wait(ctx, m)
		// A speculative session may lose its race in another profile.
		// Its cancellation says nothing about reachability here.
		if err != context.Canceled {
			return nil, dt, err
		}
	}
	return nil, 0, ctx.Err()
}

func (s *sharedProbe) finish(m *measurement, latency time.Duration, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m.latency, m.err, m.completed = latency, err, time.Now()
	if err == context.Canceled && m == s.current {
		s.current = nil
	}
	close(m.done)
}

func (s *sharedProbe) wait(ctx context.Context, m *measurement) (time.Duration, error) {
	select {
	case <-ctx.Done():
	case <-m.done:
	}
	s.mu.Lock()
	m.waiters--
	abandoned := m.waiters == 0 && m.completed.IsZero()
	if abandoned {
		s.current = nil
		m.cancel()
	}
	s.mu.Unlock()
	if abandoned {
		<-m.done
	}
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	return m.latency, m.err
}

func (c *selectionPlan) probe(ctx context.Context, t Target) (time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	slot := c.shared[probeKey{t.Node.Protocol, t.Node.ID}]
	if slot == nil || !t.Node.SharedProbe {
		return c.probeOne(ctx, t)
	}
	m, dt, err := slot.claim(ctx, t.ProfileID)
	if m == nil {
		return dt, err
	}
	probeCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	m.cancel = cancel
	go func() {
		defer cancel()
		latency, err := c.probeOne(probeCtx, t)
		slot.finish(m, latency, err)
	}()
	return slot.wait(ctx, m)
}
