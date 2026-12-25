package catalog

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hvpn/core"
	"hvpn/drivers/custom"
	"hvpn/drivers/openvpn"
	"hvpn/drivers/xray"
)

type oldStore struct {
	Library map[string]struct {
		Kind string
		Key  []byte
		Peer *struct {
			MTU                int
			Keepalive          *int
			Allowed            []netip.Prefix
			PSK                []byte
			AWG                map[string]string
			Addresses, DNSList []netip.Addr
		}
	}
	CustomKeys    map[string][]byte
	State         json.RawMessage
	Sources       map[string]string
	SourceAliases map[string]string
	Imports       map[string]struct {
		Folder   string
		Selected string `json:"selected_file"`
	}
	Nodes map[string]struct {
		ID          string
		Unsupported bool
		Outbound    json.RawMessage
		Aux         []json.RawMessage `json:"additional_outbounds"`
	}
}

type oldState struct {
	Version  int
	Settings struct {
		SwitchThresholdMs, ProbeConcurrency                                                     int
		SubscriptionRefreshMinutes, GeoRefreshHours, PingIntervalSeconds, SwitchCooldownSeconds int
		IPMode                                                                                  string
	}
	Profiles   []oldProfile
	GeoCatalog []struct{ ID, Name, Kind, Code, SourceURL string }
}

type oldProfile struct {
	ProtocolPolicy                     string
	CustomSourceID                     string
	Custom                             custom.Settings
	Description                        string
	AccessChecks                       []struct{ ID, URL string }
	ID, Name, Type, Username, AuthMode string
	AutoConnect                        bool
	Configs                            []struct {
		ID, Name, Kind, Filename, SourceLabel string
		Enabled                               *bool
		Servers                               []oldServer
	}
	Archive []oldServer
	Routing struct {
		Proxy, Ignore, Block []string
		Geo                  map[string][]string
	}
}
type oldServer struct {
	ID, Name string
	Priority int
	Enabled  *bool
	Filtered bool
}

func enabled(b *bool) bool { return b == nil || *b }

func fromStore(root *os.Root) (*Catalog, error) {
	raw, err := read(root, "store.json", 64<<20)
	if err != nil {
		return nil, ErrSource
	}
	var saved oldStore
	var state oldState
	if json.Unmarshal(raw, &saved) != nil || json.Unmarshal(saved.State, &state) != nil || state.Version != 2 || len(state.Profiles) == 0 {
		return nil, ErrFormat
	}
	if state.Profiles[len(state.Profiles)-1].ID != core.General {
		return nil, ErrFormat
	}
	c := empty()
	c.data.State = &state
	c.data.sourcePublicKeys = make(map[string]string)
	for id, item := range saved.Library {
		if item.Kind == custom.Home || item.Kind == custom.SSH {
			entry := custom.Profile{Kind: item.Kind, Seed: item.Key}
			if key := entry.PublicKey(); key != "" {
				c.data.sourcePublicKeys[id] = key
			}
		}
	}
	// Separate credentials for manual library probes, including sources
	// with no profile. Only the public catalog can authorize a server ID.
	c.data.sourceNodes = make(map[string]xray.Outbounds)
	for id, node := range saved.Nodes {
		if node.ID == id && !node.Unsupported {
			c.data.sourceNodes[id] = append(xray.Outbounds{node.Outbound}, node.Aux...)
		}
	}
	for alias, original := range saved.SourceAliases {
		if saved.Sources[original] == "" || saved.Sources[alias] != "" {
			return nil, ErrFormat
		}
		saved.Sources[alias] = saved.Sources[original]
	}
	c.data.Sources = saved.Sources
	cfg := &c.data.Config
	cfg.BlockOnFailure = true
	cfg.ParallelProbes = state.Settings.ProbeConcurrency
	cfg.MaxLatency = time.Duration(state.Settings.SwitchThresholdMs) * time.Millisecond
	cfg.IPMode = strings.ToLower(state.Settings.IPMode)
	for i, op := range state.Profiles {
		if !idPattern.MatchString(op.ID) || (op.ID == core.General) != (op.Type == "direct") {
			return nil, ErrFormat
		}
		c.data.Names[op.ID] = op.Name
		p := core.Profile{ID: op.ID, ProtocolPolicy: op.ProtocolPolicy, AutoConnect: op.AutoConnect}
		if err := c.rules(&p, op, state); err != nil {
			return nil, err
		}
		switch op.Type {
		case "direct":
			if i != len(state.Profiles)-1 {
				return nil, ErrFormat
			}
			cfg.Block = p.Rules
			continue
		case custom.Bypass, custom.SSH, custom.Home:
			entry := custom.Profile{Kind: op.Type, Settings: op.Custom, Seed: saved.CustomKeys[p.ID]}
			if peer := saved.Library[op.CustomSourceID].Peer; peer != nil && op.Type == custom.Home {
				if len(peer.Allowed) == 0 {
					return nil, ErrFormat
				}
				entry.PresharedKey, entry.AllowedIPs = peer.PSK, peer.Allowed
				entry.MTU, entry.Keepalive = peer.MTU, peer.Keepalive
				entry.AWG, entry.Addresses, entry.DNSList = peer.AWG, peer.Addresses, peer.DNSList
			}
			node, err := entry.Node()
			if err != nil {
				return nil, ErrFormat
			}
			c.data.Custom[p.ID] = entry
			if op.CustomSourceID != "" && op.Type != custom.Bypass {
				c.data.sourcePublicKeys[op.CustomSourceID] = entry.PublicKey()
			}
			p.Nodes = []core.Node{node}
			if op.Custom.All && op.Type != custom.Bypass {
				p.Rules = append(p.Rules, core.Rule{Action: core.Via, Match: core.All})
			}
		case "openvpn":
			c.data.Auth[p.ID] = authHint{op.Username, op.AuthMode}
			for _, conf := range op.Configs {
				ref, ok := saved.Imports[conf.ID]
				if !ok {
					if enabled(conf.Enabled) {
						return nil, ErrSource
					}
					c.data.Skipped++
					continue
				}
				folder := ref.Folder
				if filepath.IsAbs(folder) {
					folder = filepath.Base(folder)
				}
				if !bundlePattern.MatchString(folder) || ref.Selected != "profile.ovpn" {
					return nil, ErrFormat
				}
				fi, err := root.Lstat(folder)
				if err != nil || !fi.IsDir() {
					return nil, ErrSource
				}
				sub, err := root.OpenRoot(folder)
				if err != nil {
					return nil, ErrSource
				}
				b, _, err := readBundle(sub, "profile.ovpn", true)
				sub.Close()
				if err != nil {
					return nil, err
				}
				if _, dup := c.data.OpenVPN[conf.ID]; dup {
					return nil, ErrFormat
				}
				c.data.OpenVPN[conf.ID] = b
				if c.data.Servers[p.ID] == nil {
					c.data.Servers[p.ID] = map[string]string{}
				}
				c.data.Servers[p.ID][conf.ID] = conf.Name
				p.Nodes = append(p.Nodes, core.Node{ID: conf.ID, Protocol: openvpn.Protocol, Disabled: !enabled(conf.Enabled)})
			}
		case "subscription":
			if err := c.servers(&p, op, saved); err != nil {
				return nil, err
			}
		default:
			return nil, ErrFormat
		}
		cfg.Profiles = append(cfg.Profiles, p)
	}
	if err := c.importSets(root); err != nil {
		return nil, err
	}
	if err := c.restore(root); err != nil {
		return nil, err
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Catalog) restore(root *os.Root) error {
	raw, err := read(root, "last_connections.json", 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return ErrSource
	}
	var hints struct {
		Version  int
		Profiles map[string]struct{ ConfigID, ServerID string }
	}
	if json.Unmarshal(raw, &hints) != nil || hints.Version != 1 {
		return ErrFormat
	}
	for _, p := range c.data.Config.Profiles {
		hint := hints.Profiles[p.ID]
		for _, n := range p.Nodes {
			if _, ok := core.ProtocolGroup(p.ProtocolPolicy, n.Family); ok && !n.Disabled && (n.Protocol == xray.Protocol && n.ID == hint.ServerID || n.Protocol == openvpn.Protocol && n.ID == hint.ConfigID) {
				c.data.Saved[p.ID] = n.ID
				break
			}
		}
	}
	return nil
}

// An explicit row disable wins across configurations. A stale archive entry
// cannot re-enable a node that is still present in a disabled configuration.
func (c *Catalog) servers(p *core.Profile, op oldProfile, saved oldStore) error {
	present := map[string]bool{}
	filtered := map[string]bool{}
	disabled := map[string]bool{}
	winners := map[string]oldServer{}
	var order []string
	for _, conf := range op.Configs {
		for _, s := range conf.Servers {
			if s.Filtered {
				filtered[s.ID] = true
				continue
			}
			if !present[s.ID] {
				order = append(order, s.ID)
				present[s.ID] = true
			}
			if !enabled(s.Enabled) {
				disabled[s.ID] = true
			}
			prev, ok := winners[s.ID]
			if !ok || enabled(conf.Enabled) && (!enabled(prev.Enabled) || s.Priority > prev.Priority) {
				if !enabled(conf.Enabled) {
					off := false
					s.Enabled = &off
				}
				winners[s.ID] = s
			}
		}
	}
	for _, s := range op.Archive {
		if _, ok := winners[s.ID]; ok || filtered[s.ID] || s.Filtered {
			continue
		}
		winners[s.ID] = s
		order = append(order, s.ID)
	}
	c.data.Servers[p.ID] = map[string]string{}
	for _, id := range order {
		row := winners[id]
		node, ok := saved.Nodes[id]
		if !ok || node.Unsupported {
			c.data.Skipped++
			continue
		}
		if node.ID != id {
			return ErrFormat
		}
		out := append(xray.Outbounds{node.Outbound}, node.Aux...)
		if out.Validate() != nil {
			return ErrFormat
		}
		c.data.Xray[id] = out
		c.data.Servers[p.ID][id] = row.Name
		p.Nodes = append(p.Nodes, core.Node{ID: id, Protocol: xray.Protocol, Family: out.Family(), Transport: out.Transport(), SharedProbe: out.Family() != "cstp", Priority: row.Priority,
			Disabled: disabled[id] || !enabled(row.Enabled), Archive: !present[id]})
	}
	return nil
}

type GeoRule struct {
	ProfileID, Kind, Code, SourceURL string
	Action                           core.Action
}

func (c *Catalog) rules(p *core.Profile, op oldProfile, state oldState) error {
	for _, group := range []struct {
		key    string
		action core.Action
		list   []string
	}{
		{"proxy", core.Via, op.Routing.Proxy}, {"ignore", core.Ignore, op.Routing.Ignore}, {"block", core.Block, op.Routing.Block},
	} {
		if p.ID == core.General && group.action != core.Block {
			continue
		}
		for _, s := range group.list {
			raw := strings.TrimSpace(s)
			r := core.Rule{Action: group.action, Match: core.DomainSuffix, Value: raw}
			if ip, err := netip.ParseAddr(raw); err == nil {
				r.Match = core.CIDR
				r.Value = netip.PrefixFrom(ip, ip.BitLen()).String()
			} else if prefix, err := netip.ParsePrefix(raw); err == nil {
				r.Match = core.CIDR
				r.Value = prefix.Masked().String()
			} else if k, v, ok := strings.Cut(raw, ":"); ok {
				switch k {
				case "geoip", "geosite":
					c.data.Geo = append(c.data.Geo, GeoRule{p.ID, k, v, "", group.action})
					continue
				case "domain", "full":
					r.Match = core.Domain
					r.Value = v
				case "domain_suffix":
					r.Value = v
				case "ip_cidr":
					r.Match = core.CIDR
					r.Value = v
				default:
					return ErrFormat
				}
			} else {
				r.Value = strings.TrimPrefix(raw, "*.")
			}
			// Older editors saved domain rules pasted with a root slash.
			if r.Match == core.Domain || r.Match == core.DomainSuffix {
				r.Value = strings.TrimSuffix(r.Value, "/")
			}
			p.Rules = append(p.Rules, r)
		}
		for _, id := range op.Routing.Geo[group.key] {
			found := false
			for _, g := range state.GeoCatalog {
				if g.ID == id && (g.Kind == "geoip" || g.Kind == "geosite") {
					c.data.Geo = append(c.data.Geo, GeoRule{p.ID, g.Kind, g.Code, g.SourceURL, group.action})
					found = true
					break
				}
			}
			if !found {
				return ErrFormat
			}
		}
	}
	return nil
}
