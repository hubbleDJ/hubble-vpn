package main

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// A source is either a single configuration with its own cached nodes,
// or a custom endpoint. Never accept profile policy from this section.
func (a *archive) readSource(row object) (object, int, error) {
	kind := text(row, "type")
	configs := list(row, "configs")
	if label(row, "") == "" || len(configs) > 1 || (len(configs) == 1) != (kind == "openvpn" || kind == "subscription") {
		return nil, 0, badArchive
	}
	var s object
	var err error
	missed := 0
	switch kind {
	case "wireguard":
		s, err = readPeer(a, row)
	case "ssh", "bypass":
		s, err = localConfig(a, row, row)
	case "openvpn", "subscription":
		c, _ := configs[0].(object)
		cid := text(c, "id")
		if !validID.MatchString(cid) || len(list(c, "servers")) > 2000 {
			return nil, 0, badArchive
		}
		if kind == "openvpn" {
			if text(c, "kind") != "file" || obj(a.Bundles[cid], "files") == nil {
				return nil, 0, badArchive
			}
			s, err = localConfig(a, row, c)
		} else {
			ref := a.Sources[cid]
			switch text(c, "kind") {
			case "url":
				u, e := url.Parse(ref)
				if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(ref) > 8192 {
					return nil, 0, badArchive
				}
				if len(list(c, "servers")) == 0 {
					return object{"enabled": true, "subscription": ref, "raw": "[]", "servers": []object{}}, 0, nil
				}
			case "vless":
				if !strings.HasPrefix(ref, "vless://") || strings.ContainsAny(ref, "\r\n\t") || len(ref) > 8192 || len(list(c, "servers")) > 1 {
					return nil, 0, badArchive
				}
			case "static":
				if ref != "" {
					return nil, 0, badArchive
				}
			default:
				return nil, 0, badArchive
			}
			s, missed = readConfig(a, c)
		}
	default:
		return nil, 0, badArchive
	}
	if err != nil || s == nil {
		return nil, missed, nil
	}
	s["enabled"], s["pushed"] = true, false
	delete(s, "filters")
	for _, n := range s["servers"].([]object) {
		n["enabled"], n["priority"] = true, 0
	}
	return s, missed, nil
}

// Normalization strips route directives from the .ovpn. Keep those rules
// with its private material until a user explicitly links the source.
func readFileRoutes(bundle object, fallback []string) ([]string, error) {
	if _, ok := bundle["routeMetadata"]; !ok {
		return fallback, nil
	}
	meta := obj(bundle, "routeMetadata")
	if meta == nil || len(list(meta, "route_cidrs")) > 16384 || len(list(meta, "dns_domains")) > 1024 {
		return nil, badArchive
	}
	var routes []string
	for _, v := range list(meta, "route_cidrs") {
		cidr, _ := v.(string)
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, badArchive
		}
		routes = append(routes, "ip_cidr:"+p.Masked().String())
	}
	for _, v := range list(meta, "dns_domains") {
		d, _ := v.(string)
		if len(d) > 253 || !fileDomain.MatchString(d) {
			return nil, badArchive
		}
		routes = append(routes, "domain_suffix:"+strings.ToLower(d))
	}
	return routes, nil
}

var fileDomain = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9.-]*$")

func writeFileRoutes(routes []any) (object, error) {
	cidrs, domains := []any{}, []any{}
	for _, r := range routes {
		line, _ := r.(string)
		kind, value, _ := strings.Cut(line, ":")
		switch kind {
		case "ip_cidr":
			cidrs = append(cidrs, value)
		case "domain_suffix":
			domains = append(domains, value)
		default:
			return nil, badArchive
		}
	}
	meta := object{"route_cidrs": cidrs, "dns_domains": domains}
	_, err := readFileRoutes(object{"routeMetadata": meta}, nil)
	return meta, err
}

// JSON read from Vault uses []any. Rows constructed by the codec use []object.
func exportedConfigs(row object) []object {
	configs, _ := row["configs"].([]object)
	return configs
}

var materialFields = []string{"raw", "format", "subscription", "originalVless", "fileRoutes"}

// The private Android bridge carries one copy of each credential. Never
// collapse two different payloads on the strength of an imported ID alone.
func compactBindings(doc object) {
	sources := map[string]object{}
	library, _ := doc["library"].([]object)
	for _, s := range library {
		sources[text(s, "id")] = s
	}
	profiles, _ := doc["profiles"].([]object)
	for _, p := range profiles {
		rows, _ := p["sources"].([]object)
		for _, c := range rows {
			s := sources[text(c, "libraryId")]
			if s == nil || flag(c, "archive") || text(c, "raw") != text(s, "raw") || text(c, "format") != text(s, "format") ||
				text(c, "subscription") != text(s, "subscription") || text(c, "originalVless") != text(s, "originalVless") ||
				compact(c["fileRoutes"]) != compact(s["fileRoutes"]) {
				continue
			}
			for _, k := range materialFields {
				delete(c, k)
			}
		}
	}
}

// Resolve references only within the selection passed by Vault.
func expandBindings(doc object) error {
	index := map[string]object{}
	for _, item := range list(doc, "library") {
		s, _ := item.(object)
		index[text(s, "id")] = s
	}
	for _, item := range list(doc, "profiles") {
		p, _ := item.(object)
		for _, v := range list(p, "sources") {
			c, _ := v.(object)
			if _, ok := c["raw"]; ok {
				continue
			}
			s := index[text(c, "libraryId")]
			if s == nil || flag(c, "archive") || c == nil {
				return badArchive
			}
			for _, k := range materialFields {
				c[k] = s[k]
			}
		}
	}
	return nil
}
