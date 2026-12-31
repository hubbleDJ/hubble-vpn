package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"hvpn/core"
	"hvpn/internal/homenet"
	"hvpn/internal/sitecheck"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type archive struct {
	Version   int               `json:"version"`
	Library   []object          `json:"library,omitempty"`
	Profiles  []object          `json:"profiles"`
	Routes    []object          `json:"routes"`
	Geo       []object          `json:"geo"`
	Sources   map[string]string `json:"sources"`
	Keys      map[string]string `json:"keys"`
	Bundles   map[string]object `json:"bundles"`
	Nodes     map[string]object `json:"nodes"`
	Settings  object            `json:"settings,omitempty"`
	Databases map[string][]byte `json:"databases,omitempty"`
}

func emptyArchive() archive {
	return archive{Version: 1, Profiles: []object{}, Routes: []object{}, Geo: []object{}, Sources: map[string]string{}, Keys: map[string]string{}, Nodes: map[string]object{}, Bundles: map[string]object{}}
}
func text(m object, k string) string { s, _ := m[k].(string); return s }
func flag(m object, k string) bool   { b, _ := m[k].(bool); return b }
func enabled(m object) bool          { return m["enabled"] != false }
func obj(m object, k string) object  { o, _ := m[k].(object); return o }
func list(m object, k string) []any  { a, _ := m[k].([]any); return a }
func compact(v any) string           { b, _ := json.Marshal(v); return string(b) }
func fresh(prefix string) string     { return prefix + "-" + strings.ToLower(rand.Text()) }
func label(o object, fallback string) string {
	n := strings.TrimSpace(text(o, "name"))
	if n == "" || utf8.RuneCountInString(n) > 200 || strings.ContainsAny(n, "\r\n\x00") {
		return fallback
	}
	return n
}

var validID = regexp.MustCompile("^[a-zA-Z0-9_-]{1,80}$")
var actions = map[string]string{"proxy": "via", "ignore": "ignore", "block": "block"}
var geoPattern = regexp.MustCompile("^(geoip|geosite):[a-z0-9][a-z0-9_.:@!-]{0,119}$")
var geoNames = map[string]string{"geoip:ru": "Россия", "geosite:category-ru": "Российские домены"}

func normalized(line string) string {
	line = strings.ToLower(strings.TrimSpace(line))
	if addr, err := netip.ParseAddr(line); err == nil {
		return "ip_cidr:" + netip.PrefixFrom(addr, addr.BitLen()).String()
	}
	if p, err := netip.ParsePrefix(line); err == nil {
		return "ip_cidr:" + p.Masked().String()
	}
	kind, v, found := strings.Cut(line, ":")
	if !found {
		kind, v = "domain_suffix", strings.TrimPrefix(line, "*.")
	}
	if kind == "full" {
		kind = "domain"
	}
	if kind == "geoip" || kind == "geosite" {
		if geoPattern.MatchString(line) {
			return line
		}
		return ""
	}
	if kind != "domain" && kind != "domain_suffix" && kind != "ip_cidr" || v == "" {
		return ""
	}
	return kind + ":" + v
}
func readRules(r object, geo map[string]string, name string) (object, error) {
	if _, present := r["geo"]; present && obj(r, "geo") == nil {
		return nil, badArchive
	}
	out := object{"id": fresh("route"), "name": name}
	var rules []core.Rule
	for source, target := range actions {
		for _, group := range []object{r, obj(r, "geo")} {
			if v, exists := group[source]; exists {
				if _, ok := v.([]any); !ok {
					return nil, badArchive
				}
			}
		}
		items := []string{}
		seen := map[string]bool{}
		for _, entry := range list(r, source) {
			value, _ := entry.(string)
			line := normalized(value)
			if line == "" {
				return nil, badArchive
			}
			if !seen[line] {
				items = append(items, line)
				seen[line] = true
			}
			kind, match, _ := strings.Cut(line, ":")
			if !geoPattern.MatchString(line) {
				rules = append(rules, core.Rule{Action: core.Via, Match: core.Match(kind), Value: match})
			}
		}
		for _, entry := range list(obj(r, "geo"), source) {
			id, _ := entry.(string)
			line := geo[id]
			if !geoPattern.MatchString(line) {
				return nil, badArchive
			}
			if !seen[line] {
				items = append(items, line)
				seen[line] = true
			}
		}
		out[target] = items
	}
	c, err := core.New(core.Config{Profiles: []core.Profile{{ID: "validate", Rules: rules}}}, nil, nil)
	if err != nil {
		return nil, badArchive
	}
	c.Close()
	return out, nil
}
func noRules(set object) bool {
	for _, key := range actions {
		if len(set[key].([]string)) > 0 {
			return false
		}
	}
	return true
}

func mobileServer(row object, node descriptor) object {
	if node.Parameters == nil {
		node.Parameters = map[string]string{}
	}
	priority, _ := row["priority"].(float64)
	if priority < -999 || priority > 999 {
		priority = 0
	}
	return object{"id": node.ID, "name": label(row, node.Name), "protocol": node.Protocol, "familyID": node.Family, "needsAuth": node.NeedsAuth, "transport": node.Transport, "priority": int(priority), "enabled": enabled(row), "parameters": node.Parameters}
}

func readPeer(a *archive, p object) (object, error) {
	custom := obj(p, "custom")
	port, _ := custom["port"].(float64)
	raw := text(p, "hvpnAndroidWireGuard")
	if raw == "" {
		endpoint := net.JoinHostPort(text(custom, "host"), strconv.Itoa(int(port)))
		raw = fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = %s\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0\n", a.Keys[text(p, "id")], text(custom, "ip"), text(custom, "dns"), text(custom, "key"), endpoint)
	}
	raw = strings.TrimSpace(raw)
	node, err := wireguard(raw)
	if err != nil {
		return nil, err
	}
	return object{"id": fresh("config"), "name": label(object{"name": p["hvpnAndroidSource"]}, "WireGuard"), "raw": raw, "enabled": enabled(p), "servers": []object{peerRow(p, node)}}, nil
}
func readConfig(a *archive, c object) (object, int) {
	var servers []object
	var outbounds []json.RawMessage
	skipped := 0
	seen := map[string]bool{}
	for _, item := range list(c, "servers") {
		row, _ := item.(object)
		id := text(row, "id")
		node := a.Nodes[id]
		if id == "" || text(node, "id") != id || flag(node, "unsupported") || len(list(node, "additional_outbounds")) > 1 {
			skipped++
			continue
		}
		wire := compact(node["outbound"])
		if extra := list(node, "additional_outbounds"); len(extra) > 0 {
			wire = compact(object{"outbounds": append([]any{node["outbound"]}, extra...)})
		}
		entries, err := parse(wire)
		if len(entries) == 1 && len(entries[0].extra) != len(list(node, "additional_outbounds")) {
			err = unsafeConfig
		}
		if err != nil || len(entries) != 1 || entries[0].home != nil || seen[entries[0].ID] {
			skipped++
			continue
		}
		n := entries[0]
		for k, v := range filterValues(func(k string) string { return text(obj(node, "compatibility_parameters"), k) }) {
			n.Parameters[k] = v
		}
		seen[n.ID] = true
		servers = append(servers, mobileServer(row, n))
		outbounds = append(outbounds, n.storedOutbound())
	}
	ref := a.Sources[text(c, "id")]
	subscription := ""
	if u, err := url.Parse(ref); err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil {
		subscription = ref
	}
	if len(servers) == 0 && strings.HasPrefix(ref, "vless://") && len(list(c, "servers")) == 0 {
		if nodes, err := parse(ref); err == nil && len(nodes) == 1 {
			servers = append(servers, mobileServer(nil, nodes[0]))
			outbounds = append(outbounds, nodes[0].storedOutbound())
		}
	}
	raw := compact(outbounds)
	if len(servers) == 0 || len(servers) > 512 || len(raw) > 2<<20 {
		return nil, skipped + len(servers)
	}
	source := object{"id": fresh("config"), "name": label(c, "Конфигурация"), "raw": raw, "subscription": subscription, "filters": c["filters"], "enabled": enabled(c), "servers": servers}
	if text(c, "kind") == "vless" && strings.HasPrefix(ref, "vless://") && len(servers) == 1 && !strings.ContainsAny(ref, "\r\n") {
		source["originalVless"] = ref
	}
	return source, skipped
}

// Keep desktop-only profiles opaque. Retain their own private records only.
// Android never opens filenames or runs commands stored in a desktop bundle.
func (a archive) detached(p object) string {
	return compact(a.subset(p))
}
func (a archive) detachedSource(row object) string {
	b := a.subset(row)
	b.Profiles = []object{}
	b.Library = []object{row}
	return compact(b)
}
func (a archive) subset(p object) archive {
	b := emptyArchive()
	b.Profiles = append(b.Profiles, p)
	if key, ok := a.Keys[text(p, "id")]; ok {
		b.Keys[text(p, "id")] = key
	}
	rules := []object{obj(p, "routing"), obj(p, "customRouting")}
	for _, r := range a.Routes {
		if text(r, "id") == text(p, "routingProfileId") {
			b.Routes = append(b.Routes, r)
			rules = append(rules, obj(r, "routing"))
		}
	}
	needed := map[string]bool{}
	for _, r := range rules {
		for k := range actions {
			for _, v := range list(obj(r, "geo"), k) {
				if id, ok := v.(string); ok {
					needed[id] = true
				}
			}
		}
	}
	for _, g := range a.Geo {
		if needed[text(g, "id")] {
			b.Geo = append(b.Geo, g)
		}
	}
	nodes := func(rows []any) {
		for _, v := range rows {
			row, _ := v.(object)
			id := text(row, "id")
			if n, ok := a.Nodes[id]; ok {
				b.Nodes[id] = n
			}
		}
	}
	for _, v := range list(p, "configs") {
		c, _ := v.(object)
		id := text(c, "id")
		if value, ok := a.Bundles[id]; ok {
			b.Bundles[id] = value
		}
		if value, ok := a.Sources[id]; ok {
			b.Sources[id] = value
		}
		nodes(list(c, "servers"))
	}
	nodes(list(p, "archive"))
	return b
}

func fromArchive(data []byte) (object, error) {
	return readArchive(data, false)
}

func syncOrigin(row object) string {
	if s := text(row, "syncOrigin"); validID.MatchString(s) {
		return s
	}
	return text(row, "id")
}

func importedFilters(p object) ([]homenet.Filter, error) {
	raw, exists := p["networkFilters"]
	if rule := text(p, "networkRule"); rule != "" {
		if exists || !homenet.Valid(rule) {
			return nil, badArchive
		}
		return homenet.Legacy(rule), nil
	}
	if !exists {
		return []homenet.Filter{}, nil
	}
	var filters []homenet.Filter
	decoder := json.NewDecoder(strings.NewReader(compact(raw)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&filters) != nil || filters == nil || !homenet.ValidFilters(filters) {
		return nil, badArchive
	}
	return filters, nil
}

func readArchive(data []byte, stage bool) (object, error) {
	var a archive
	if json.Unmarshal(data, &a) != nil || a.Version != 1 || a.Profiles == nil || a.Routes == nil || a.Geo == nil || len(a.Library) > 4000 || len(a.Profiles) > 40 || len(a.Routes) > 1000 || len(a.Geo) > 200 {
		return nil, badArchive
	}
	configIDs := map[string]bool{}
	for _, p := range a.Profiles {
		if len(list(p, "configs")) > 100 {
			return nil, badArchive
		}
		filters, err := importedFilters(p)
		if err != nil {
			return nil, err
		}
		p["networkFilters"] = filters
		delete(p, "networkRule")
		for _, v := range list(p, "configs") {
			c, _ := v.(object)
			id := text(c, "id")
			if !validID.MatchString(id) || configIDs[id] || len(list(c, "servers")) > 2000 {
				return nil, badArchive
			}
			configIDs[id] = true
		}
	}
	for _, rows := range [][]object{a.Profiles, a.Routes, a.Geo, a.Library} {
		seen := map[string]bool{}
		for _, row := range rows {
			id := text(row, "id")
			if !validID.MatchString(id) || seen[id] {
				return nil, badArchive
			}
			seen[id] = true
		}
	}
	geo := map[string]string{}
	names := object{}
	for _, row := range a.Geo {
		kind := text(row, "kind")
		link := text(row, "sourceUrl")
		if link == "" || link == "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/"+kind+".dat" {
			key := kind + ":" + strings.ToLower(text(row, "code"))
			if !geoPattern.MatchString(key) {
				return nil, badArchive
			}
			geo[text(row, "id")] = key
			names[key] = label(row, text(row, "code"))
		}
	}
	profiles, sets, shelf := []object{}, []object{}, []object{}
	routes := map[string]string{}
	skipped, omitted := 0, 0
	for _, r := range a.Routes {
		if obj(r, "routing") == nil {
			return nil, badArchive
		}
		set, err := readRules(obj(r, "routing"), geo, label(r, "Правила"))
		if err != nil {
			omitted++
			continue
		}
		set["syncOrigin"] = syncOrigin(r)
		routes[text(r, "id")] = text(set, "id")
		sets = append(sets, set)
	}
	general := ""
	generalChecks := []string{}
	var generalIcon string
	var generalAuto bool
	links := map[string]string{}
	link := func(id string) string {
		if id == "" {
			return ""
		}
		if links[id] == "" {
			links[id] = fresh("src")
		}
		return links[id]
	}
	library := []object{}
	incompatible := 0
	sourceConfigs := map[string]bool{}
	for _, row := range a.Library {
		for _, raw := range list(row, "configs") {
			c, _ := raw.(object)
			cid := text(c, "id")
			if sourceConfigs[cid] {
				return nil, badArchive
			}
			sourceConfigs[cid] = true
		}
		source, missed, err := a.readSource(row)
		if err != nil {
			return nil, err
		}
		if source != nil {
			id := link(text(row, "id"))
			source["syncOrigin"] = syncOrigin(row)
			source["id"], source["libraryId"], source["name"] = id, id, label(row, "")
			library = append(library, source)
		}
		if source == nil || missed > 0 {
			// Keep the exact original for a return transfer even if this
			// device can only use part of its server list.
			incompatible++
			shelf = append(shelf, object{"id": fresh("stored"), "syncOrigin": "s:" + syncOrigin(row), "name": label(row, ""), "type": "source", "raw": a.detachedSource(row)})
		}
	}
	for _, p := range a.Profiles {
		if _, exists := p["routing"]; exists && obj(p, "routing") == nil {
			return nil, badArchive
		}
		name := label(p, "Профиль")
		kind := text(p, "type")
		if (kind == "direct") != (text(p, "id") == "general") || kind == "" {
			return nil, badArchive
		}
		saved := func() {
			if kind == "direct" {
				omitted++
				return
			}
			shelf = append(shelf, object{"id": fresh("stored"), "syncOrigin": "p:" + syncOrigin(p), "name": name, "type": kind, "raw": a.detached(p)})
		}
		if flag(p, "hvpnStoredOnly") || kind != "subscription" && kind != "wireguard" && kind != "direct" && kind != "ssh" && kind != "bypass" && kind != "openvpn" {
			saved()
			continue
		}
		sources := []object{}
		var retained []any
		retainArchive := false
		count := 0
		if kind == "wireguard" {
			s, err := readPeer(&a, p)
			if err != nil {
				saved()
				continue
			}
			sources = append(sources, s)
		} else if kind == "ssh" || kind == "bypass" {
			s, err := localConfig(&a, p, p)
			if err != nil {
				saved()
				continue
			}
			sources = append(sources, s)
		} else if kind == "openvpn" {
			for _, v := range list(p, "configs") {
				c, _ := v.(object)
				s, err := localConfig(&a, p, c)
				if s != nil {
					s["libraryId"] = link(text(c, "sourceId"))
				}
				if err != nil {
					sources = nil
					break
				}
				sources = append(sources, s)
			}
			if len(sources) == 0 {
				saved()
				continue
			}
		} else if kind == "subscription" {
			for _, v := range list(p, "configs") {
				c, _ := v.(object)
				if !validFilters(c) {
					return nil, badArchive
				}
				s, n := readConfig(&a, c)
				if s != nil {
					s["libraryId"] = link(text(c, "sourceId"))
				}
				count += n
				if s == nil || n > 0 {
					retained = append(retained, c)
				}
				if s != nil {
					sources = append(sources, s)
				}
			}
			if rows := list(p, "archive"); len(rows) > 0 {
				groups := map[string][]any{}
				var order []string
				for _, item := range rows {
					row, _ := item.(object)
					id := text(row, "sourceId")
					if groups[id] == nil {
						order = append(order, id)
					}
					groups[id] = append(groups[id], item)
				}
				for _, id := range order {
					reserve, n := readConfig(&a, object{"name": "Архив", "servers": groups[id]})
					if reserve != nil {
						reserve["libraryId"] = link(id)
						reserve["archive"] = true
						sources = append(sources, reserve)
					}
					count += n
					retainArchive = retainArchive || n > 0 || reserve == nil
				}
			}
			if len(sources) == 0 && len(list(p, "configs"))+len(list(p, "archive")) > 0 {
				saved()
				continue
			}

		}
		if id := text(p, "customSourceId"); id != "" && len(sources) == 1 {
			sources[0]["libraryId"] = link(id)
		}
		route, private := "", ""
		if rid := text(p, "routingProfileId"); rid != "" {
			route = routes[rid]
			if own := obj(p, "customRouting"); own != nil {
				set, err := readRules(own, geo, name+" · свои")
				if err != nil {
					saved()
					continue
				}
				if !noRules(set) {
					private = text(set, "id")
					sets = append(sets, set)
				}
			}
			if route == "" {
				saved()
				continue
			}
		} else {
			set, err := readRules(obj(p, "routing"), geo, name)
			if err != nil {
				saved()
				continue
			}
			if kind == "direct" {
				generalIcon = text(p, "icon")
				generalAuto = flag(p, "autoConnect")
				for _, item := range list(p, "accessChecks") {
					row, _ := item.(object)
					generalChecks = append(generalChecks, importCheck(row))
				}
				if !validChecks(generalChecks) {
					generalChecks = nil
					omitted++
				}
			}
			if kind == "direct" && len(set["block"].([]string)) == 0 {
				continue
			}
			originalPeer := kind == "wireguard" && text(p, "hvpnAndroidWireGuard") != "" && len(set["ignore"].([]string))+len(set["block"].([]string)) == 0
			if !(((kind == "wireguard" || kind == "ssh") && flag(obj(p, "custom"), "all") && noRules(set)) || flag(p, "hvpnAndroidDefault") && (noRules(set) || originalPeer)) {
				route = text(set, "id")
				private = route
				sets = append(sets, set)
			}
		}
		if kind == "direct" {
			general = route
			continue
		}
		if len(retained) > 0 || retainArchive {
			// Keep archived nodes and any partially supported configuration
			// intact for a return transfer without attaching them to the VPN.
			copy := maps.Clone(p)
			if retained == nil {
				retained = []any{}
			}
			copy["configs"] = retained
			if !retainArchive {
				delete(copy, "archive")
			}
			copy["autoConnect"] = false
			copy["hvpnStoredOnly"] = true
			copy["name"] = name + " · архив"
			shelf = append(shelf, object{"id": fresh("stored"), "syncOrigin": "p:" + syncOrigin(p), "name": copy["name"], "type": kind, "raw": a.detached(copy)})
			skipped += count
		}
		checks := []string{}
		for _, check := range list(p, "accessChecks") {
			row, _ := check.(object)
			checks = append(checks, importCheck(row))
		}
		if !validChecks(checks) {
			saved()
			continue
		}
		profiles = append(profiles, object{"id": fresh("profile"), "syncOrigin": syncOrigin(p), "checks": checks, "protocolPolicy": text(p, "protocolPolicy"), "icon": text(p, "icon"), "description": text(p, "description"), "autoConnect": flag(p, "autoConnect"), "networkFilters": p["networkFilters"], "username": text(p, "username"), "otp": text(p, "authMode") == "otp", "all": (kind == "wireguard" || kind == "ssh") && flag(obj(p, "custom"), "all") && route != "", "name": name, "type": map[string]string{"wireguard": "WireGuard", "subscription": "Подписки", "ssh": "SSH", "bypass": "Напрямую", "openvpn": "OpenVPN"}[kind], "route": route, "privateRoute": private, "sources": sources})
	}
	if stage && a.Databases != nil && stageDatabases(a.Databases) != nil {
		return nil, badArchive
	}

	// Unsupported bindings still belong to their original profile. Keep the
	// local dependency IDs so an exclusion cannot send them as free sources.
	for _, item := range shelf {
		var kept archive
		if json.Unmarshal([]byte(text(item, "raw")), &kept) != nil {
			return nil, badArchive
		}
		needs := map[string]bool{}
		add := func(id string) {
			if local := links[id]; local != "" {
				needs["s:"+local] = true
			}
		}
		for _, s := range kept.Library {
			add(text(s, "id"))
		}
		for _, p := range kept.Profiles {
			add(text(p, "customSourceId"))
			for _, raw := range list(p, "configs") {
				c, _ := raw.(object)
				add(text(c, "sourceId"))
			}
			if local := routes[text(p, "routingProfileId")]; local != "" {
				needs["r:"+local] = true
			}
		}
		item["dependencies"] = needs
	}
	return object{"library": library, "storedSources": incompatible, "geoNames": names, "otherGeo": len(a.Geo) - len(geo), "profiles": profiles, "sets": sets, "generalRoute": general, "generalIcon": generalIcon, "generalAutoConnect": generalAuto, "generalChecks": generalChecks, "stored": shelf, "skipped": skipped, "omitted": omitted, "settings": a.Settings, "desktopSettings": a.Settings != nil, "databases": a.Databases != nil}, nil
}
func importCheck(row object) string {
	return sitecheck.Spec{URL: text(row, "url"), Mode: text(row, "mode"), Service: text(row, "service")}.Encode()
}
