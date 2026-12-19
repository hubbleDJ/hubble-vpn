package catalog

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"hvpn/core"
)

// Only the selected entries from verified local Xray GeoIPList / GeoSiteList
// assets are included in the portable snapshot. No fetch or source URL follows.
func (c *Catalog) importSets(root *os.Root) error {
	if len(c.data.Geo) == 0 {
		return nil
	}
	data, err := read(root, "geodata/status.json", 65536)
	if err == os.ErrNotExist {
		return nil
	} // the host may supply ExpandGeo
	var meta struct {
		Version string
		Files   map[string]struct{ SHA256 string }
	}
	if err != nil || json.Unmarshal(data, &meta) != nil {
		return ErrGeo
	}
	if hash, e := hex.DecodeString(meta.Version); e != nil || len(hash) != 32 {
		return ErrGeo
	}
	c.data.Sets = map[string][]byte{}
	for _, kind := range []string{"geosite", "geoip"} {
		name := kind + ".dat"
		wanted := map[string]bool{}
		for _, ref := range c.data.Geo {
			if ref.Kind == kind && localSource(ref) {
				wanted[code(ref)] = true
			}
		}
		if len(wanted) == 0 {
			continue
		}
		path := filepath.Join("geodata", "versions", meta.Version, name)
		data, err := read(root, path, 256<<20)
		if err != nil {
			return ErrGeo
		}
		hash := sha256.Sum256(data)
		if hex.EncodeToString(hash[:]) != meta.Files[name].SHA256 {
			return ErrGeo
		}
		for len(data) > 0 && len(wanted) > 0 {
			f, ok := next(&data)
			if !ok {
				return ErrGeo
			}
			if f.key != 1 || f.wire != 2 {
				continue
			}
			entry := f.buf
			for len(entry) > 0 {
				key, ok := next(&entry)
				if !ok {
					return ErrGeo
				}
				if key.key != 1 {
					continue
				}
				tag := strings.ToLower(string(key.buf))
				if wanted[tag] {
					c.data.Sets[kind+":"+tag] = append([]byte(nil), f.buf...)
					delete(wanted, tag)
				}
				break
			}
		}
	}
	return nil
}

func localSource(ref GeoRule) bool {
	return ref.SourceURL == "" || ref.SourceURL == "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/"+ref.Kind+".dat"
}
func code(r GeoRule) string {
	return strings.TrimPrefix(strings.ToLower(r.Code), "!")
}

func localSets(entries map[string][]byte) func(GeoRule) ([]core.Rule, error) {
	cache := map[string]*geoSet{}
	return func(ref GeoRule) ([]core.Rule, error) {
		key := ref.Kind + ":" + strings.ToLower(ref.Code)
		if !localSource(ref) || (ref.Kind != "geoip" && ref.Kind != "geosite") {
			return nil, ErrGeo
		}
		if cache[key] == nil {
			raw := entries[ref.Kind+":"+code(ref)]
			set, err := parseSet(raw, ref)
			if err != nil {
				return nil, err
			}
			cache[key] = set
		}
		return []core.Rule{{Match: core.Group, Value: key, Set: cache[key]}}, nil
	}
}

// Minimal bounded protobuf reader for Xray geodat.proto. Unknown fields are
// skipped, invalid lengths and unsupported wire encodings fail closed.
type field struct {
	key, wire, num uint64
	buf            []byte
}

func next(data *[]byte) (field, bool) {
	key, n := binary.Uvarint(*data)
	if n <= 0 || key < 8 {
		return field{}, false
	}
	*data = (*data)[n:]
	f := field{key: key >> 3, wire: key & 7}
	var size uint64
	switch f.wire {
	case 0:
		f.num, n = binary.Uvarint(*data)
		if n <= 0 {
			return f, false
		}
		*data = (*data)[n:]
		return f, true
	case 1:
		size = 8
	case 2:
		size, n = binary.Uvarint(*data)
		if n <= 0 {
			return f, false
		}
		*data = (*data)[n:]
	case 5:
		size = 4
	default:
		return f, false
	}
	if size > uint64(len(*data)) {
		return f, false
	}
	f.buf = (*data)[:size]
	*data = (*data)[size:]
	return f, true
}

type geoSet struct {
	ip, reverse   bool
	networks      map[netip.Prefix]bool
	bits          []int
	suffix, exact map[string]bool
	contains      []string
	patterns      []*regexp.Regexp
}

func parseSet(raw []byte, ref GeoRule) (*geoSet, error) {
	g := &geoSet{ip: ref.Kind == "geoip", networks: map[netip.Prefix]bool{}, suffix: map[string]bool{}, exact: map[string]bool{}}
	lengths := map[int]bool{}
	valid, hasEntries := false, false
	for len(raw) > 0 {
		f, ok := next(&raw)
		if !ok {
			return nil, ErrGeo
		}
		switch f.key {
		case 1:
			valid = strings.EqualFold(string(f.buf), code(ref))
		case 2:
			if f.wire != 2 {
				return nil, ErrGeo
			}
			var number uint64
			var value []byte
			b := f.buf
			for len(b) > 0 {
				attr, ok := next(&b)
				if !ok {
					return nil, ErrGeo
				}
				if attr.key > 2 {
					continue
				}
				if (attr.key == 1) == g.ip {
					if attr.wire != 2 {
						return nil, ErrGeo
					}
					value = attr.buf
				} else {
					if attr.wire != 0 {
						return nil, ErrGeo
					}
					number = attr.num
				}
			}
			if len(value) == 0 {
				return nil, ErrGeo
			}
			hasEntries = true
			if g.ip {
				ip, ok := netip.AddrFromSlice(value)
				if !ok || number > uint64(ip.BitLen()) {
					return nil, ErrGeo
				}
				bits := int(number)
				g.networks[netip.PrefixFrom(ip, bits).Masked()] = true
				if !lengths[bits] {
					lengths[bits] = true
					g.bits = append(g.bits, bits)
				}
			} else {
				text := string(value)
				switch number {
				case 0:
					g.contains = append(g.contains, strings.ToLower(text))
				case 1:
					re, err := regexp.Compile(text)
					if err != nil {
						return nil, ErrGeo
					}
					g.patterns = append(g.patterns, re)
				case 2:
					g.suffix[strings.ToLower(text)] = true
				case 3:
					g.exact[strings.ToLower(text)] = true
				default:
					return nil, ErrGeo
				}
			}
		case 3:
			if g.ip {
				g.reverse = f.num != 0
			}
		}
	}
	if !valid || !hasEntries {
		return nil, ErrGeo
	}
	if strings.HasPrefix(ref.Code, "!") {
		if !g.ip {
			return nil, ErrGeo
		}
		g.reverse = !g.reverse
	}
	return g, nil
}

func (g *geoSet) Contains(host string, ip netip.Addr) bool {
	if g.ip {
		if !ip.IsValid() {
			return false
		}
		for _, bits := range g.bits {
			if bits <= ip.BitLen() && g.networks[netip.PrefixFrom(ip, bits).Masked()] {
				return !g.reverse
			}
		}
		return g.reverse
	}
	if host == "" {
		return false
	}
	if g.exact[host] {
		return true
	}
	for label := host; label != ""; {
		if g.suffix[label] {
			return true
		}
		_, label, _ = strings.Cut(label, ".")
	}
	for _, part := range g.contains {
		if strings.Contains(host, part) {
			return true
		}
	}
	for _, re := range g.patterns {
		if re.MatchString(host) {
			return true
		}
	}
	return false
}

// GeoSet compiles one entry from a caller-verified Xray GeoIPList or GeoSiteList.
func GeoSet(data []byte, kind, tag string) (core.Set, error) {
	if kind != "geoip" && kind != "geosite" {
		return nil, ErrGeo
	}
	for len(data) > 0 {
		field, ok := next(&data)
		if !ok {
			return nil, ErrGeo
		}
		if field.key != 1 || field.wire != 2 {
			continue
		}
		entry := field.buf
		for len(entry) > 0 {
			code, ok := next(&entry)
			if !ok {
				return nil, ErrGeo
			}
			if code.key != 1 {
				continue
			}
			if strings.EqualFold(string(code.buf), tag) {
				return parseSet(field.buf, GeoRule{Kind: kind, Code: tag})
			}
			break
		}
	}
	return nil, ErrGeo
}
