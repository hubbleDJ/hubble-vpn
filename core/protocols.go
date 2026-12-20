package core

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
)

// Family describes the validated outbound, independently of the driver key.
type Capability struct {
	ID, Name, Driver, Transport            string
	UDP, Probe, Parallel, Separate, Legacy bool
}

var capabilities = []Capability{
	{"vless", "VLESS", "xray", "tcp", true, true, true, false, false},
	{"vmess", "VMess", "xray", "tcp", true, true, true, false, false},
	{"trojan", "Trojan", "xray", "tcp", true, true, true, false, false},
	{"shadowsocks", "Shadowsocks", "xray", "tcp", true, true, true, false, false},
	{"ss2022", "Shadowsocks 2022", "xray", "tcp", true, true, true, false, false},
	{"hy2", "Hysteria 2", "xray", "quic", true, true, true, false, false},
	{"hy1", "Hysteria v1", "remote", "quic", false, true, true, false, true},
	{"tuic4", "TUIC v4", "remote", "quic", false, true, true, false, true},
	{"tuic5", "TUIC v5", "remote", "quic", false, true, true, false, false},
	{"anytls", "AnyTLS", "remote", "tls", false, true, true, false, false},
	{"naive", "NaïveProxy · H2", "remote", "h2", false, true, true, false, false},
	{"trusttunnel", "TrustTunnel · H2", "remote", "h2", false, true, true, false, false},
	{"socks5", "SOCKS5", "remote", "tcp", true, true, true, false, false},
	{"http", "HTTP CONNECT", "remote", "tcp", false, true, true, false, false},
	{"https", "HTTPS CONNECT", "remote", "tls", false, true, true, false, false},
	{"wireguard", "WireGuard", "wireguard", "udp", true, false, false, true, false},
	{"awg1", "AmneziaWG 1.0", "wireguard", "udp", true, false, false, true, false},
	{"awg15", "AmneziaWG 1.5", "wireguard", "udp", true, false, false, true, false},
	{"awg2", "AmneziaWG 2.0", "wireguard", "udp", true, false, false, true, false},
	{"ssh", "SSH", "ssh", "tcp", false, false, false, true, false},
	{"cstp", "Cisco CSTP", "remote", "tls", true, false, false, true, false},
	{"openvpn", "OpenVPN", "openvpn", "", true, false, false, true, false},
}

func Capabilities() []Capability { return slices.Clone(capabilities) }
func CapabilityFor(id string) (Capability, bool) {
	for _, c := range capabilities {
		if c.ID == id {
			return c, true
		}
	}
	return Capability{}, false
}

var ErrPolicy = errors.New("no server allowed by protocol policy")

// Empty is the pre-policy automatic mode. "only:vless" and
// "priority:tuic5,vless;trojan" are portable across both stores.
// Unlisted families are never an implicit last resort.
func ProtocolGroup(policy, family string) (int, bool) {
	c, known := CapabilityFor(family)
	if policy == "" || policy == "auto" {
		return 0, !c.Legacy
	}
	mode, list, _ := strings.Cut(policy, ":")
	if !known || c.Separate || len(list) > 512 {
		return 0, false
	}
	if mode == "only" {
		return 0, list == family
	}
	if mode != "priority" {
		return 0, false
	}
	seen := map[string]bool{}
	found := -1
	for i, g := range strings.Split(list, ";") {
		for _, v := range strings.Split(g, ",") {
			def, ok := CapabilityFor(v)
			if !ok || def.Separate || seen[v] {
				return 0, false
			}
			seen[v] = true
			if family == v {
				found = i
			}
		}
	}
	return found, found >= 0
}

// ApplyPolicy owns the copy used for lifecycle, live updates and probes.
// It never mutates the library or the user's per-server priority.
func ApplyPolicy(p Profile) Profile {
	p.Nodes = slices.Clone(p.Nodes)
	for i := range p.Nodes {
		n := &p.Nodes[i]
		g, allowed := ProtocolGroup(p.ProtocolPolicy, n.Family)
		n.Group = g
		n.Excluded = !allowed
		n.Disabled = n.Disabled || !allowed
	}
	return p
}

// Run the existing selection algorithm per tier, keeping a single global
// deadline. No candidate in a lower tier can win a race against a higher one.
func (c *selectionPlan) selectTiered(ctx context.Context, p *profile, a *attempt, opts Selection) (*egress, error) {
	run := func(ctx context.Context, s *profile) (*egress, error) {
		if a.fast {
			return c.firstReady(ctx, s, a, opts)
		}
		return c.establish(ctx, s, a, opts.SavedNode)
	}
	groups := map[int][]Node{}
	anyExcluded := false
	maxGroup := 0
	for _, n := range p.nodes {
		anyExcluded = anyExcluded || n.Excluded
		if n.Disabled || c.drivers[n.Protocol] == nil {
			continue
		}
		maxGroup = max(n.Group, maxGroup)
		k := n.Group
		if n.Archive {
			k += len(capabilities)
		}
		groups[k] = append(groups[k], n)
	}
	if len(groups) == 0 && anyExcluded {
		return nil, ErrPolicy
	}
	if maxGroup == 0 {
		return run(ctx, p)
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	end, _ := ctx.Deadline()
	last := ErrNoServers
	left := len(groups)
	for i := 0; i < 2*len(capabilities); i++ {
		nodes := groups[i]
		if len(nodes) == 0 {
			continue
		}
		limit := time.Until(end) / time.Duration(left)
		left--
		if i < len(capabilities) && len(groups) > 1 {
			limit = min(limit, 12*time.Second)
		}
		part, stop := context.WithTimeout(ctx, limit)
		sub := &profile{id: p.id, nodes: nodes, lastSuccess: p.lastSuccess}
		e, err := run(part, sub)
		stop()
		if err == nil || errors.Is(err, ErrAuth) || ctx.Err() != nil {
			return e, err
		}
		if last != ErrAccess {
			last = err
		}
	}
	return nil, last
}
