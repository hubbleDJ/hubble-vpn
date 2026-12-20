package catalog

import (
	"bytes"
	"context"
	"maps"
	"slices"

	"hvpn/core"
	"hvpn/drivers/custom"
	"hvpn/drivers/openvpn"
	"hvpn/drivers/xray"
)

// Runtime contains host-supplied capabilities. Paths and credentials never
// come from the imported profile. No engine starts until Connect or Start.
type Runtime struct {
	// A desktop host can delegate OpenVPN to a narrowly scoped system helper.
	OpenVPNTransport          func(openvpn.Driver) core.Driver
	XrayBinary, OpenVPNBinary string
	XrayNetwork               func() (string, []string)
	CheckAddress              string
	Direct                    core.Dialer
	Bind                      func(openvpn.Interface) (openvpn.Link, error)
	Credentials               func(ctx context.Context, target core.Target, username, mode string) (string, string, error)
	ExpandGeo                 func(GeoRule) ([]core.Rule, error)
}

func (c *Catalog) LastSuccessful() map[string]string      { return maps.Clone(c.data.Saved) }
func (c *Catalog) ProfileName(id string) string           { return c.data.Names[id] }
func (c *Catalog) ServerName(profile, node string) string { return c.data.Servers[profile][node] }

// Config returns an independent copy. Never discard unknown filters or blocks.
func (c *Catalog) Config(expand func(GeoRule) ([]core.Rule, error)) (core.Config, error) {
	cfg := c.data.Config
	cfg.Profiles = slices.Clone(cfg.Profiles)
	cfg.Block = slices.Clone(cfg.Block)
	groups := map[string]*[]core.Rule{core.General: &cfg.Block}
	for i := range cfg.Profiles {
		p := &cfg.Profiles[i]
		p.Nodes = slices.Clone(p.Nodes)
		p.Rules = slices.Clone(p.Rules)
		groups[p.ID] = &p.Rules
	}
	if expand == nil {
		expand = localSets(c.data.Sets)
	}
	for _, ref := range c.data.Geo {
		dst := groups[ref.ProfileID]
		if expand == nil || dst == nil {
			return core.Config{}, ErrGeo
		}
		rules, err := expand(ref)
		if err != nil || len(rules) == 0 {
			return core.Config{}, ErrGeo
		}
		for _, r := range rules {
			r.Action = ref.Action
			*dst = append(*dst, r)
		}
	}
	return cfg, nil
}

func (c *Catalog) NewCore(rt Runtime) (*core.Core, error) {
	cfg, err := c.Config(rt.ExpandGeo)
	if err != nil {
		return nil, err
	}
	return core.New(cfg, c.Drivers(rt, cfg.IPMode), rt.Direct)
}

func (c *Catalog) Drivers(rt Runtime, mode string) map[string]core.Driver {
	if rt.Bind == nil {
		rt.Bind = openvpn.SystemLink
	}
	op := openvpn.Driver{Binary: rt.OpenVPNBinary, IPMode: mode, Bind: rt.Bind,
		Lookup: func(t core.Target) (openvpn.Bundle, error) {
			b, ok := c.data.OpenVPN[t.Node.ID]
			if !ok {
				return openvpn.Bundle{}, core.ErrConfig
			}
			return b, nil
		}}
	if rt.Credentials != nil {
		op.Credentials = func(ctx context.Context, t core.Target) (string, string, error) {
			hint := c.data.Auth[t.ProfileID]
			return rt.Credentials(ctx, t, hint.Username, hint.Mode)
		}
	}
	xr := xray.Driver{Credentials: func(ctx context.Context, t core.Target) (string, string, error) {
		if rt.Credentials == nil {
			return "", "", core.ErrAuth
		}
		return rt.Credentials(ctx, t, "", "password")
	}, Uplink: rt.Direct, Binary: rt.XrayBinary, IPMode: mode, CheckAddress: rt.CheckAddress, Network: rt.XrayNetwork,
		Lookup: func(t core.Target) (xray.Outbounds, error) {
			out, ok := c.data.Xray[t.Node.ID]
			if !ok {
				return nil, core.ErrConfig
			}
			return out, nil
		}}
	var transport core.Driver = op
	if rt.OpenVPNTransport != nil {
		transport = rt.OpenVPNTransport(op)
	}
	own := custom.Driver{Profiles: c.data.Custom, Direct: rt.Direct, IPMode: mode}
	return map[string]core.Driver{custom.Bypass: own, custom.SSH: own, custom.Home: own, openvpn.Protocol: transport, xray.Protocol: xr}
}

// SourceDriver never publishes library servers as routing candidates.
// xray.Driver validates the selected outbounds before starting the process.
func (c *Catalog) SourceDriver(rt Runtime, mode string) core.Driver {
	return xray.Driver{Uplink: rt.Direct, Binary: rt.XrayBinary, IPMode: mode, CheckAddress: rt.CheckAddress, Network: rt.XrayNetwork,
		Lookup: func(t core.Target) (xray.Outbounds, error) {
			out, ok := c.data.sourceNodes[t.Node.ID]
			if !ok {
				return nil, core.ErrConfig
			}
			return out, nil
		}}
}

// LoginHint exposes only whether the UI needs to prompt. The login itself
// remains private and is supplied to Runtime.Credentials on demand.
func (c *Catalog) LoginHint(id string) (saved, otp bool) {
	hint := c.data.Auth[id]
	return hint.Username != "", hint.Mode == "otp"
}

// RequiresLogin checks normalized OpenVPN options, including profiles that
// have no saved username. Certificate-only clients need no credential sheet.
func (c *Catalog) RequiresLogin(node string) bool {
	raw := c.data.OpenVPN[node].Config
	return bytes.HasPrefix(raw, []byte("auth-user-pass\n")) || bytes.Contains(raw, []byte("\nauth-user-pass\n"))
}

// WithProfile adds a standalone .ovpn or Xray file to an independent catalog.
// A nil rules slice keeps routes extracted from the file. The caller must
// explicitly request any catch-all. Existing sessions are never reconfigured.
func (c *Catalog) WithProfile(id, path string, rules []core.Rule) (*Catalog, error) {
	if !idPattern.MatchString(id) || id == core.General {
		return nil, ErrFormat
	}
	more, err := Import(path)
	if err != nil {
		return nil, err
	}
	if more.data.State != nil || len(more.data.Config.Profiles) != 1 {
		return nil, ErrFormat
	}
	p := more.data.Config.Profiles[0]
	name := more.data.Names[p.ID]
	p.ID = id
	if rules != nil {
		for _, r := range rules {
			if r.Match == core.Group || r.Set != nil {
				return nil, ErrFormat
			}
		}
		p.Rules = slices.Clone(rules)
	}
	next := &Catalog{data: c.data}
	next.data.Names = maps.Clone(c.data.Names)
	next.data.Names[id] = name
	next.data.OpenVPN = maps.Clone(c.data.OpenVPN)
	next.data.Xray = maps.Clone(c.data.Xray)
	for i, n := range p.Nodes {
		key := id + "_" + n.ID
		if _, ok := next.data.OpenVPN[key]; ok {
			return nil, ErrFormat
		}
		if _, ok := next.data.Xray[key]; ok {
			return nil, ErrFormat
		}
		if n.Protocol == openvpn.Protocol {
			next.data.OpenVPN[key] = more.data.OpenVPN[n.ID]
		} else {
			next.data.Xray[key] = more.data.Xray[n.ID]
		}
		p.Nodes[i].ID = key
	}
	next.data.Config.Profiles = append(slices.Clone(c.data.Config.Profiles), p)
	next.data.Skipped += more.data.Skipped
	if err := next.validate(); err != nil {
		return nil, err
	}
	return next, nil
}

func (c *Catalog) SourcePublicKey(id string) string { return c.data.sourcePublicKeys[id] }

func (c *Catalog) ClientPublicKey(id string) string { return c.data.Custom[id].PublicKey() }
