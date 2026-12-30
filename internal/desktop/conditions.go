package desktop

import (
	"context"
	"strings"

	"hvpn/core"
	"hvpn/internal/homenet"
)

type networkDecision struct {
	rule    string
	allowed bool
}

type networkProbe func(context.Context, []string) (string, bool)

func (b *board) networkRules() []string {
	var rules []string
	for _, p := range b.pub.prefs.Profiles {
		if p.AutoConnect && p.ID != core.General && p.NetworkRule != "" {
			rules = append(rules, p.NetworkRule)
		}
	}
	return rules
}

func (b *board) sampleNetwork() (string, bool) {
	rules := b.networkRules()
	if len(rules) == 0 || b.probeHome == nil {
		return "", true
	}
	return b.probeHome(b.ctx, rules)
}

// Only transitions change the requested state. A manual stop must survive
// subsequent scheduler ticks, and Stop Routing disarms all profiles.
func (b *board) reconcileNetwork(identity string, online, initial bool) {
	for id := range b.conditions {
		p := b.pub.prefs.profile(id)
		if !p.AutoConnect || p.NetworkRule == "" {
			delete(b.conditions, id)
			if p.AutoConnect && !initial {
				b.wanted[id] = true
			}
		}
	}
	for _, p := range b.pub.prefs.Profiles {
		if !p.AutoConnect || p.NetworkRule == "" || p.ID == core.General {
			continue
		}
		prev, ok := b.conditions[p.ID]
		if !online && ok && prev.rule == p.NetworkRule {
			continue
		}
		next := networkDecision{p.NetworkRule, homenet.Allows(p.NetworkRule, identity)}
		if ok && prev == next && !initial {
			continue
		}
		b.conditions[p.ID] = next
		if initial {
			continue
		}
		if next.allowed {
			b.clearRetry(p.ID)
			b.wanted[p.ID] = true
		} else if b.wanted[p.ID] || b.waitAuth[p.ID] {
			b.submit(commandData{Action: "disconnect", ProfileID: p.ID}, true)
		}
	}
}

func (b *board) pausedByNetwork(id string) bool {
	d, ok := b.conditions[id]
	return ok && !d.allowed
}

func matchesLink(rules []string, link string) bool {
	if len(rules) == 0 { // user-initiated enrollment
		return true
	}
	for _, rule := range rules {
		_, saved, _ := strings.Cut(rule, "|")
		if strings.HasPrefix(saved, link+"|") {
			return true
		}
	}
	return false
}
