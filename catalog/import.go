// Package catalog imports immutable Hvpn snapshots without invoking either
// daemon. Private material is never part of a public core.Config.
package catalog

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"hvpn/core"
	"hvpn/drivers/custom"
	"hvpn/drivers/openvpn"
	"hvpn/drivers/xray"
)

var (
	ErrSource = errors.New("cannot read private snapshot or referenced files")
	ErrFormat = errors.New("invalid or unsupported configuration")
	ErrGeo    = errors.New("routing requires GeoIP/GeoSite expansion")
)
var idPattern = regexp.MustCompile("^[A-Za-z0-9_-]{1,80}$")
var bundlePattern = regexp.MustCompile("^bundle-[a-f0-9]{24}$")
var credentialPattern = regexp.MustCompile("^credential-[0-9]+[.]bin$")

type snapshot struct {
	Custom           map[string]custom.Profile
	Config           core.Config
	Saved            map[string]string
	Names            map[string]string
	Servers          map[string]map[string]string
	Xray             map[string]xray.Outbounds
	sourceNodes      map[string]xray.Outbounds
	sourcePublicKeys map[string]string
	OpenVPN          map[string]openvpn.Bundle
	Auth             map[string]authHint
	Geo              []GeoRule
	Sets             map[string][]byte
	Skipped          int
	// Keep grouping, labels, access checks and subscription sources for the app.
	State   *oldState
	Sources map[string]string
}
type authHint struct{ Username, Mode string }

// Catalog deliberately keeps credentials and imported data unexported.
type Catalog struct{ data snapshot }

func (*Catalog) String() string   { return "Hvpn catalog (private)" }
func (*Catalog) GoString() string { return "Hvpn catalog (private)" }

func empty() *Catalog {
	return &Catalog{snapshot{Custom: map[string]custom.Profile{}, Saved: map[string]string{}, Names: map[string]string{},
		Servers: map[string]map[string]string{}, Xray: map[string]xray.Outbounds{},
		OpenVPN: map[string]openvpn.Bundle{}, Auth: map[string]authHint{}}}
}

type Summary struct{ Profiles, OpenVPN, Xray, Archive, Disabled, Skipped, Rules, Geo, Restorable int }

func (c *Catalog) Summary() Summary {
	s := Summary{Profiles: len(c.data.Config.Profiles), Skipped: c.data.Skipped,
		Rules: len(c.data.Config.Block), Geo: len(c.data.Geo), Restorable: len(c.data.Saved)}
	for _, p := range c.data.Config.Profiles {
		s.Rules += len(p.Rules)
		for _, n := range p.Nodes {
			if n.Protocol == xray.Protocol {
				s.Xray++
			} else if n.Protocol == openvpn.Protocol {
				s.OpenVPN++
			}
			if n.Archive {
				s.Archive++
			}
			if n.Disabled {
				s.Disabled++
			}
		}
	}
	return s
}

func read(root *os.Root, name string, limit int64) ([]byte, error) {
	if !filepath.IsLocal(name) {
		return nil, ErrSource
	}
	info, err := root.Lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, ErrSource
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, ErrSource
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, ErrSource
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, ErrSource
	}
	return b, nil
}

func readBundle(root *os.Root, name string, legacy bool) (openvpn.Bundle, openvpn.Metadata, error) {
	raw, err := read(root, name, 4<<20)
	if err != nil {
		return openvpn.Bundle{}, openvpn.Metadata{}, ErrSource
	}
	return openvpn.Parse(raw, func(path string) ([]byte, error) {
		if legacy && !credentialPattern.MatchString(path) {
			return nil, ErrSource
		}
		return read(root, path, 4<<20)
	})
}

// Import accepts a legacy data directory, store.json, a standalone .ovpn
// file with relative references, or Xray outbound/config JSON.
func Import(path string) (*Catalog, error) {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSource
	}
	parent, name := filepath.Dir(path), filepath.Base(path)
	if fi.IsDir() {
		parent = path
		name = "store.json"
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, ErrSource
	}
	defer root.Close()
	if name == "store.json" {
		return fromStore(root)
	}
	c := empty()
	p := core.Profile{ID: "imported"}
	c.data.Names[p.ID] = strings.TrimSuffix(name, filepath.Ext(name))
	switch strings.ToLower(filepath.Ext(name)) {
	case ".ovpn", ".conf":
		b, meta, err := readBundle(root, name, false)
		if err != nil {
			return nil, ErrSource
		}
		p.Nodes = []core.Node{{ID: "config", Protocol: openvpn.Protocol}}
		c.data.OpenVPN["config"] = b
		for _, prefix := range meta.Routes {
			p.Rules = append(p.Rules, core.Rule{Match: core.CIDR, Value: prefix.String(), Action: core.Via})
		}
	case ".json":
		raw, err := read(root, name, 64<<20)
		if err != nil {
			return nil, ErrSource
		}
		var doc struct {
			Outbounds []json.RawMessage
			State     json.RawMessage
		}
		if json.Unmarshal(raw, &doc) != nil {
			return nil, ErrFormat
		}
		if doc.State != nil {
			return nil, ErrFormat
		}
		if len(doc.Outbounds) == 0 {
			doc.Outbounds = []json.RawMessage{raw}
		}
		if err := c.importXray(&p, doc.Outbounds); err != nil {
			return nil, err
		}
	default:
		return nil, ErrFormat
	}
	c.data.Config.Profiles = []core.Profile{p}
	return c, c.validate()
}

func (c *Catalog) importXray(p *core.Profile, entries []json.RawMessage) error {
	var aux, main []json.RawMessage
	for _, item := range entries {
		var row struct {
			Protocol string
			Settings struct{ Fragment json.RawMessage }
		}
		if json.Unmarshal(item, &row) != nil {
			return ErrFormat
		}
		switch row.Protocol {
		case "vless", "vmess", "shadowsocks", "trojan", "hysteria":
			main = append(main, item)
		case "freedom":
			if row.Settings.Fragment != nil {
				aux = append(aux, item)
			}
		case "blackhole", "dns":
		default:
			c.data.Skipped++
		}
	}
	if len(main) == 0 {
		return ErrFormat
	}
	for i, item := range main {
		id := "outbound-" + strconv.Itoa(i+1)
		out := append(xray.Outbounds{item}, aux...)
		if out.Validate() != nil {
			return ErrFormat
		}
		c.data.Xray[id] = out
		p.Nodes = append(p.Nodes, core.Node{ID: id, Protocol: xray.Protocol, Family: out.Family(), Transport: out.Transport(), SharedProbe: true})
	}
	return nil
}

// Existing reads the current user's catalogue without acquiring write access,
// launching services, or creating a second storage directory.
func Existing() (*Catalog, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, ErrSource
	}
	return Import(filepath.Join(home, ".hvpn"))
}

func (c *Catalog) validate() error {
	for _, p := range c.data.Config.Profiles {
		if !idPattern.MatchString(p.ID) {
			return ErrFormat
		}
		for _, n := range p.Nodes {
			if !idPattern.MatchString(n.ID) || n.Address != "" {
				return ErrFormat
			}
			switch n.Protocol {
			case custom.Bypass, custom.SSH, custom.Home:
				if expected, err := c.data.Custom[p.ID].Node(); err != nil || expected != n {
					return ErrFormat
				}
			case xray.Protocol:
				if c.data.Xray[n.ID].Validate() != nil {
					return ErrFormat
				}
			case openvpn.Protocol:
				b := c.data.OpenVPN[n.ID]
				if _, _, err := openvpn.Parse(b.Config, func(path string) ([]byte, error) { return b.Files[path], nil }); err != nil {
					return ErrFormat
				}
			default:
				return ErrFormat
			}
		}
	}
	instance, err := core.New(c.data.Config, nil, nil)
	if err != nil {
		return ErrFormat
	}
	return instance.Close()
}
