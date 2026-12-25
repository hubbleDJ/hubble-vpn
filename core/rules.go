package core

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type Action string

const (
	Via    Action = "via"
	Ignore Action = "ignore"
	Block  Action = "block"
	Direct Action = "direct"
)

type Match string

const (
	Domain       Match = "domain"
	DomainSuffix Match = "domain_suffix"
	CIDR         Match = "ip_cidr"
	All          Match = "all"
	Group        Match = "group"
)

// Set is a read-only, precompiled group of destinations.
type Set interface {
	Contains(host string, ip netip.Addr) bool
}

type Rule struct {
	Action Action
	Match  Match
	Value  string
	Set    Set `json:"-"`
}

type Route struct {
	ProfileID string
	SessionID uint64
	Action    Action
}

type matcher struct {
	Rule
	prefix netip.Prefix
}

func hostname(raw string) (string, bool) {
	name := strings.ToLower(strings.TrimSuffix(raw, "."))
	if len(name) == 0 || len(name) > 253 {
		return "", false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", false
			}
		}
	}
	return name, true
}

func compile(rules []Rule, general bool) ([]matcher, error) {
	out := make([]matcher, 0, len(rules))
	var via4, via6 bool
	for i, r := range rules {
		bad := fmt.Errorf("invalid routing rule %d", i+1)
		if r.Action != Block && (general || (r.Action != Via && r.Action != Ignore)) {
			return nil, bad
		}
		m := matcher{Rule: r}
		switch r.Match {
		case Group:
			if r.Set == nil {
				return nil, bad
			}
		case Domain, DomainSuffix:
			name, ok := hostname(r.Value)
			if !ok {
				return nil, bad
			}
			if _, err := netip.ParseAddr(name); err == nil {
				return nil, bad
			}
			m.Value = name
		case CIDR:
			p, err := netip.ParsePrefix(r.Value)
			if err != nil || p.Addr().Is4In6() {
				return nil, bad
			}
			m.prefix = p.Masked()
			// The pair of default routes means "all except exclusions".
			// A single family must never capture names of unknown family.
			if r.Action == Via && p.Bits() == 0 {
				via4 = via4 || p.Addr().Is4()
				via6 = via6 || p.Addr().Is6()
			}
		case All:
			if r.Value != "" {
				return nil, bad
			}
		default:
			return nil, bad
		}
		out = append(out, m)
	}
	if via4 && via6 {
		out = append(out, matcher{Rule: Rule{Action: Via, Match: All}})
	}
	return out, nil
}

type destination struct {
	name string
	ip   netip.Addr
}

func parseHost(host string) (destination, error) {
	if ip, err := netip.ParseAddr(strings.TrimSuffix(host, ".")); err == nil && ip.Zone() == "" {
		return destination{ip: ip.Unmap()}, nil
	}
	if name, ok := hostname(host); ok {
		return destination{name: name}, nil
	}
	return destination{}, ErrDestination
}

func destinationOf(address string) (destination, error) {
	host, port, err := net.SplitHostPort(address)
	p, e := strconv.ParseUint(port, 10, 16)
	if err != nil || e != nil || p == 0 {
		return destination{}, ErrDestination
	}
	return parseHost(host)
}

// Block wins over Ignore, which wins over Via, independent of input order.
func match(rules []matcher, d destination) Action {
	var result Action
	for _, m := range rules {
		var hit bool
		switch m.Match {
		case Group:
			hit = m.Set.Contains(d.name, d.ip)
		case All:
			hit = true
		case CIDR:
			hit = m.prefix.Contains(d.ip)
		case Domain:
			hit = d.name == m.Value
		case DomainSuffix:
			hit = d.name == m.Value || strings.HasSuffix(d.name, "."+m.Value)
		}
		if hit {
			if m.Action == Block {
				return Block
			}
			if result == "" || m.Action == Ignore {
				result = m.Action
			}
		}
	}
	return result
}

// Route is a read-only decision for a hostname or literal IP, without a port.
// It does not resolve names via the system resolver.
func (c *Core) Route(host string) (Route, error) {
	d, err := parseHost(host)
	if err != nil {
		return Route{}, err
	}
	r, _, err := c.pick(d, "")
	return r, err
}

// Ignores reports a deliberate exclusion (including geo rules). Adding an
// exact Via rule cannot override it. Keep it out of remediation previews.
func (c *Core) Ignores(profileID, host string) bool {
	d, err := parseHost(host)
	if err != nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	p := c.profiles[profileID]
	return p != nil && match(p.rules, d) == Ignore
}

// A tunnel may reserve its exact TCP management endpoint. Only the actual
// dial target qualifies, never SNI, a subnet or all traffic on the same port.
type directEndpoint interface{ DirectEndpoint() string }

func (c *Core) pick(d destination, tcpTarget string) (Route, *egress, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return Route{}, nil, ErrClosed
	}
	if (c.ipMode == "ipv4" && d.ip.Is6()) || (c.ipMode == "ipv6" && d.ip.Is4()) {
		return Route{ProfileID: General, Action: Block}, nil, nil
	}
	for _, p := range c.order {
		switch match(p.rules, d) {
		case Block:
			return Route{ProfileID: p.id, Action: Block}, nil, nil
		case Via:
			if c.blockOnFailure && ((p.active == nil && (p.pending != nil || p.lastError != "")) ||
				(p.active != nil && p.accessLost == p.active.id)) {
				return Route{ProfileID: p.id, Action: Block}, nil, nil
			}
			if p.active != nil {
				if tcpTarget != "" {
					for _, other := range c.order {
						if other.active == nil {
							continue
						}
						if ep, ok := other.active.transport.(directEndpoint); ok && strings.EqualFold(ep.DirectEndpoint(), tcpTarget) {
							return Route{ProfileID: General, Action: Direct}, c.direct, nil
						}
					}
				}
				return Route{ProfileID: p.id, SessionID: p.active.id, Action: Via}, p.active, nil
			}
		}
	}
	if match(c.block, d) == Block {
		return Route{ProfileID: General, Action: Block}, nil, nil
	}
	return Route{ProfileID: General, Action: Direct}, c.direct, nil
}

// DialContext selects once, without retrying a failed or blocked flow directly.
func (c *Core) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return c.DialWithName(ctx, network, address, "")
}

// DialWithName considers a TLS or HTTP hostname alongside the original IP.
// The hostname can select a route but cannot rewrite the requested endpoint.
func (c *Core) DialWithName(ctx context.Context, network, address, name string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
	default:
		return nil, ErrNetwork
	}
	d, err := destinationOf(address)
	if err != nil {
		return nil, err
	}
	if d.ip.IsValid() && name != "" {
		if host, ok := hostname(name); ok {
			d.name = host
		}
	}
	tcpTarget := ""
	if strings.HasPrefix(network, "tcp") {
		tcpTarget = address
	}
	r, e, err := c.pick(d, tcpTarget)
	if err != nil {
		return nil, err
	}
	if r.Action == Block {
		return nil, ErrBlocked
	}
	if e == nil {
		return nil, ErrNoDirect
	}
	if r.Action == Direct && (c.ipMode == "ipv4" || c.ipMode == "ipv6") {
		family := c.ipMode[3:]
		if len(network) == 3 {
			network += family
		} else if network[3:] != family {
			return nil, ErrBlocked
		}
	}
	return e.dial(ctx, network, address)
}
