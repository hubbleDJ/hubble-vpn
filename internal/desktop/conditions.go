package desktop

import (
	"context"
	"slices"
	"time"

	"hvpn/core"
	"hvpn/internal/homenet"
)

type networkDecision struct {
	rule    []homenet.Filter
	allowed bool
}

type networkProbe func(context.Context, []homenet.Filter, wifiInfo) (homenet.Network, bool)

func (b *board) networkRules() []homenet.Filter {
	var rules []homenet.Filter
	for _, p := range b.pub.prefs.Profiles {
		if p.AutoConnect && p.ID != core.General && len(p.NetworkFilters) > 0 {
			rules = append(rules, p.NetworkFilters...)
		}
	}
	return rules
}

func (b *board) sampleNetwork() (homenet.Network, bool) {
	rules := b.networkRules()
	if len(rules) == 0 || b.probeNetwork == nil {
		return homenet.Network{}, true
	}
	wifi := b.wifi
	// Do not retain an old SSID if the UI has stopped reporting or the Mac slept.
	if time.Since(b.wifiUpdated) > 15*time.Second {
		wifi = wifiInfo{}
	}
	return b.probeNetwork(b.ctx, rules, wifi)
}

// Only transitions change the requested state. A manual stop must survive
// subsequent scheduler ticks, and Stop Routing disarms all profiles.
func (b *board) reconcileNetwork(identity homenet.Network, online, initial bool) {
	for id := range b.conditions {
		p := b.pub.prefs.profile(id)
		if !p.AutoConnect || len(p.NetworkFilters) == 0 {
			delete(b.conditions, id)
			if p.AutoConnect && !initial {
				b.wanted[id] = true
			}
		}
	}
	for _, p := range b.pub.prefs.Profiles {
		if !p.AutoConnect || len(p.NetworkFilters) == 0 || p.ID == core.General {
			continue
		}
		prev, ok := b.conditions[p.ID]
		unchanged := ok && slices.Equal(prev.rule, p.NetworkFilters)
		if !online && unchanged {
			continue
		}
		next := networkDecision{p.NetworkFilters, homenet.Allows(p.NetworkFilters, identity)}
		if unchanged && prev.allowed == next.allowed && !initial {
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

type wifiInfo struct{ Interface, SSID string }
