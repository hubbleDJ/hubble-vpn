package core

import (
	"context"
	"slices"
	"sync"
)

// Keep one queue across live configuration changes. A lower limit drains
// existing work without cancelling it or admitting a second pool of probes.
type probePool struct {
	mu             sync.Mutex
	limit, running int
	waiting        []chan struct{}
}

func (p *probePool) width() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.limit
}

func (p *probePool) resize(limit int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.limit = limit
	p.admit()
}

func (p *probePool) admit() {
	for p.running < p.limit && len(p.waiting) != 0 {
		p.running++
		close(p.waiting[0])
		p.waiting = p.waiting[1:]
	}
}

func (p *probePool) acquire(ctx context.Context) error {
	p.mu.Lock()
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return err
	}
	if p.running < p.limit {
		p.running++
		p.mu.Unlock()
		return nil
	}
	ready := make(chan struct{})
	p.waiting = append(p.waiting, ready)
	p.mu.Unlock()
	select {
	case <-ready:
		return nil
	case <-ctx.Done():
		p.mu.Lock()
		if i := slices.Index(p.waiting, ready); i >= 0 {
			p.waiting = slices.Delete(p.waiting, i, i+1)
		} else {
			// Cancellation raced with the grant. Return that slot.
			p.running--
			p.admit()
		}
		p.mu.Unlock()
		return ctx.Err()
	}
}

func (p *probePool) release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running--
	p.admit()
}
