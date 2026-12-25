package core

import (
	"context"
	"net"
	"slices"
	"time"
)

// Apply validates the complete replacement before publishing a routing change.
// Address-family changes require a fresh capture and are handled by the host.
func (c *Core) Apply(cfg Config, drivers map[string]Driver) error {
	next, err := New(cfg, drivers, nil)
	if err != nil {
		return err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	if c.ipMode != next.ipMode {
		c.mu.Unlock()
		return ErrConfig
	}
	var retired []*egress
	for i, spec := range next.order {
		p := c.profiles[spec.id]
		if p == nil {
			continue
		}
		// A reordered profile keeps its session and its loss monitor. Do not
		// keep using a server the user explicitly removed or disabled.
		if p.active != nil && !slices.ContainsFunc(spec.nodes, func(n Node) bool {
			return n.ID == p.active.choice.node.ID && n.Protocol == p.active.choice.node.Protocol && !n.Disabled
		}) {
			retired = append(retired, p.detach())
			if next.blockOnFailure {
				p.lastError = ErrLost.Error()
			}
		}
		if p.pending != nil && !slices.Equal(p.nodes, spec.nodes) {
			for _, n := range p.nodes {
				if !n.Disabled && !slices.ContainsFunc(spec.nodes, func(s Node) bool {
					return n.ID == s.ID && n.Group == s.Group && n.Protocol == s.Protocol && n.Family == s.Family && !s.Disabled
				}) {
					p.pending.cancel()
					p.pending = nil
					break
				}
			}
		}
		p.auto, p.nodes, p.rules = spec.auto, spec.nodes, spec.rules
		next.order[i], next.profiles[p.id] = p, p
	}
	for id, p := range c.profiles {
		if next.profiles[id] == nil {
			retired = append(retired, p.detach())
		}
	}
	c.blockOnFailure = next.blockOnFailure
	c.probes.resize(next.probes.limit)
	next.probes = c.probes
	c.selectionPlan, c.order, c.profiles, c.block = next.selectionPlan, next.order, next.profiles, next.block
	c.wg.Add(1)
	c.mu.Unlock()
	defer c.wg.Done()
	for _, e := range retired {
		_ = release(e)
	}
	return nil
}

// ParallelProbes is the active server limit shared by probes and selection.
func (c *Core) ParallelProbes() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.probes.width()
}

// ProbeNode shares the concurrency limit with automatic server selection.
// It never activates a session or changes the current route.
func (c *Core) ProbeNode(ctx context.Context, id, node string) (time.Duration, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, ErrClosed
	}
	p := c.profiles[id]
	if p != nil {
		for _, n := range p.nodes {
			if n.ID != node || n.Disabled || c.drivers[n.Protocol] == nil {
				continue
			}
			plan := c.selectionPlan
			c.nextID++
			t := Target{ProfileID: id, Node: n, Attempt: c.nextID}
			c.wg.Add(1)
			c.mu.Unlock()
			defer c.wg.Done()
			return plan.probe(ctx, t)
		}
	}
	c.mu.Unlock()
	return 0, ErrUnknown
}

// ProbeSource measures one immutable proxy from a private library snapshot.
// The temporary driver is visible only to this probe. It cannot participate in
// routing, failover or selection. Share the live timeout and concurrency pool.
func (c *Core) ProbeSource(ctx context.Context, node Node, driver Driver) (time.Duration, error) {
	if node.ID == "" || node.Protocol == "" || node.Disabled || driver == nil {
		return 0, ErrConfig
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, ErrClosed
	}
	plan := c.selectionPlan
	plan.drivers = map[string]Driver{node.Protocol: driver}
	c.nextID++
	target := Target{Node: node, Attempt: c.nextID}
	c.wg.Add(1)
	c.mu.Unlock()
	defer c.wg.Done()
	return plan.probe(ctx, target)
}

// DialProfile is for user-configured access checks. Pin to a specific session
// so a disconnected profile can never silently fall back to direct access.
func (c *Core) DialProfile(ctx context.Context, id string, session uint64, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, ErrNetwork
	}
	if _, err := destinationOf(address); err != nil {
		return nil, err
	}
	c.mu.RLock()
	e := c.direct
	if id != General {
		e = nil
		if p := c.profiles[id]; p != nil {
			e = p.active
		}
	}
	c.mu.RUnlock()
	if e == nil || e.id != session {
		return nil, ErrLost
	}
	return e.dial(ctx, network, address)
}

// HoldRoutes closes the gap between installing a new capture and starting
// the requested sessions. Disconnect still releases a profile immediately.
func (c *Core) HoldRoutes(ids []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.blockOnFailure || c.closed {
		return
	}
	for _, id := range ids {
		if p := c.profiles[id]; p != nil && p.active == nil && p.pending == nil && p.lastError == "" {
			p.lastError = ErrLost.Error()
		}
	}
}

// ConfirmAccessFailure is called only after a second, session-pinned check.
// Block new flows immediately when fail-closed routing is enabled. Keep the
// session until the pending failover has either committed or returned.
func (c *Core) ConfirmAccessFailure(id string, session uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.profiles[id]
	if c.closed || p == nil || p.active == nil || p.active.id != session {
		return false
	}
	if p.quarantine == nil {
		p.quarantine = make(map[string]time.Time)
	}
	p.quarantine[p.active.choice.node.ID] = time.Now().Add(15 * time.Minute)
	if c.blockOnFailure {
		p.accessLost = session
	}
	return c.blockOnFailure
}

// FailSession retires an unhealthy session without changing its routes to
// direct. A delayed check must not tear down a replacement or a manual stop.
func (c *Core) FailSession(id string, session uint64) {
	c.mu.Lock()
	p := c.profiles[id]
	if c.closed || p == nil || p.pending != nil || p.active == nil || p.active.id != session {
		c.mu.Unlock()
		return
	}
	old := p.active
	p.active = nil
	p.lastError = ErrLost.Error()
	if p.accessLost == session {
		p.lastError = ErrAccess.Error()
	}
	c.mu.Unlock()
	_ = release(old)
}
