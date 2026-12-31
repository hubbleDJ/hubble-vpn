package main

import (
	"encoding/base64"
	"encoding/json"
	"hvpn/internal/sitecheck"
	"strings"
)

func (a *archive) writeRules(set object) object {
	geo := object{}
	rules := object{"geo": geo}
	for key, target := range actions {
		lines, ids := []string{}, []string{}
		for _, v := range list(set, target) {
			line, _ := v.(string)
			name := geoNames[line]
			if name == "" {
				name = line
			}
			if !geoPattern.MatchString(line) {
				lines = append(lines, line)
				continue
			}
			kind, code, _ := strings.Cut(line, ":")
			id := ""
			for _, g := range a.Geo {
				if text(g, "kind") == kind && text(g, "code") == code && text(g, "sourceUrl") == "" {
					id = text(g, "id")
				}
			}
			if id == "" {
				id = fresh("geo")
				a.Geo = append(a.Geo, object{"id": id, "name": name, "kind": kind, "code": code, "sourceUrl": ""})
			}
			ids = append(ids, id)
		}
		rules[key] = lines
		geo[key] = ids
	}
	return rules
}

// Reject ambiguous dependencies instead of replacing a credential belonging
// to a different profile in a combined export.
func mergeRows(rows *[]object, extra []object) error {
	known := map[string]string{}
	for _, r := range *rows {
		known[text(r, "id")] = compact(r)
	}
	for _, r := range extra {
		id := text(r, "id")
		if old, exists := known[id]; exists {
			if old != compact(r) {
				return badArchive
			}
			continue
		}
		*rows = append(*rows, r)
	}
	return nil
}
func (a *archive) addStored(raw string) error {
	var b archive
	if json.Unmarshal([]byte(raw), &b) != nil || b.Version != 1 || len(b.Profiles)+len(b.Library) != 1 {
		return badArchive
	}
	if mergeRows(&a.Geo, b.Geo) != nil || mergeRows(&a.Routes, b.Routes) != nil {
		return badArchive
	}
	var p object
	pid := fresh("profile")
	if len(b.Library) == 1 {
		p = b.Library[0]
		pid = fresh("src")
	} else {
		p = b.Profiles[0]
		p["autoConnect"] = false
	}
	original := text(p, "id")
	p["id"] = pid
	if key, ok := b.Keys[original]; ok {
		a.Keys[pid] = key
	}
	for _, v := range list(p, "configs") {
		c, ok := v.(object)
		if !ok {
			return badArchive
		}
		cid := text(c, "id")
		id := fresh("config")
		c["id"] = id
		if ref, ok := b.Sources[cid]; ok {
			a.Sources[id] = ref
		}
		if bundle, ok := b.Bundles[cid]; ok {
			a.Bundles[id] = bundle
		}
	}
	for id, node := range b.Nodes {
		if old, ok := a.Nodes[id]; ok && compact(old) != compact(node) {
			return badArchive
		}
		a.Nodes[id] = node
	}
	if len(b.Library) == 1 {
		a.Library = append(a.Library, p)
	} else {
		a.Profiles = append(a.Profiles, p)
	}
	return nil
}
func (a *archive) addProfile(p object, routes map[string]object) error {
	id := fresh("profile")
	out := object{"id": id, "syncOrigin": text(p, "id"), "type": "subscription", "name": text(p, "name"), "icon": text(p, "icon"), "description": text(p, "description"), "autoConnect": flag(p, "autoConnect")}
	filters, err := importedFilters(p)
	if err != nil {
		return err
	}
	if len(filters) > 0 {
		out["networkFilters"] = filters
	}
	if v := text(p, "protocolPolicy"); v != "" {
		out["protocolPolicy"] = v
	}
	var checks []object
	for _, v := range list(p, "checks") {
		checks = append(checks, exportCheck(v))
	}
	if len(checks) > 0 {
		out["accessChecks"] = checks
	}
	if rid := text(p, "route"); rid != "" {
		r, ok := routes[rid]
		if !ok {
			return badArchive
		}
		out["routing"] = r["routing"]
		if own := text(p, "privateRoute"); own != rid {
			out["routingProfileId"], out["customRouting"] = r["id"], object{}
			if own != "" {
				s, ok := routes[own]
				if !ok {
					return badArchive
				}
				out["customRouting"] = s["routing"]
			}
		}
	} else {
		out["hvpnAndroidDefault"] = true
	}
	if err := a.writeSources(out, p, list(p, "sources")); err != nil {
		return err
	}
	a.Profiles = append(a.Profiles, out)
	return nil
}

// Library entries use the same material tables as profile bindings, but
// have no profile, routing, auto-connect or access-check state of their own.
func (a *archive) writeSources(out, p object, inputs []any) error {
	id := text(out, "id")
	var configs []object
	var reserve []object
	present := map[string]bool{}
	for _, v := range inputs {
		source, _ := v.(object)
		material := text(source, "raw")
		entries, err := localSource(text(source, "format"), material)
		rows := list(source, "servers")
		if err != nil || len(entries) != len(rows) || len(entries) == 0 {
			return badArchive
		}
		if entries[0].vpn != nil {
			cid := fresh("config")
			out["type"] = "openvpn"
			out["username"] = text(p, "username")
			if flag(p, "otp") {
				out["authMode"] = "otp"
			}
			row, _ := rows[0].(object)
			configs = append(configs, object{"id": cid, "name": text(source, "name"), "kind": "file", "sourceId": text(source, "libraryId"), "filename": "profile.ovpn", "enabled": enabled(source) && enabled(row), "hvpnAndroidPeer": row})
			var files object
			if json.Unmarshal([]byte(material), &files) != nil {
				return badArchive
			}
			bundle := object{"files": files, "pushed": flag(source, "pushed")}
			if routes := list(source, "fileRoutes"); len(routes) > 0 {
				meta, err := writeFileRoutes(routes)
				if err != nil {
					return err
				}
				bundle["routeMetadata"] = meta
			}
			a.Bundles[cid] = bundle
			continue
		}
		if h := entries[0].home; h != nil {
			out["customSourceId"] = text(source, "libraryId")
			if len(inputs) != 1 {
				return badArchive
			}
			if h.Kind != "wireguard" {
				out["type"] = h.Kind
				out["enabled"] = enabled(source)
				out["hvpnAndroidPeer"] = rows[0]
				if h.Kind == "ssh" {
					a.Keys[id] = base64.StdEncoding.EncodeToString(h.Seed)
					out["custom"] = object{"host": h.Host, "port": h.Port, "user": h.User, "key": h.Key, "all": flag(p, "all") || flag(out, "hvpnAndroidDefault")}
				}
				continue
			}
			out["type"] = "wireguard"
			out["custom"] = object{"host": h.Host, "port": h.Port, "ip": h.IP, "dns": h.DNS, "key": h.Key, "all": flag(p, "all") || flag(out, "hvpnAndroidDefault") && fullTunnel(h)}
			if flag(out, "hvpnAndroidDefault") && !fullTunnel(h) {
				networks := []string{}
				for _, prefix := range h.AllowedIPs {
					networks = append(networks, "ip_cidr:"+prefix.String())
				}
				out["routing"] = object{"proxy": networks}
			}
			out["enabled"] = enabled(source)
			out["hvpnAndroidPeer"] = rows[0]
			out["hvpnAndroidWireGuard"] = material
			out["hvpnAndroidSource"] = text(source, "name")
			a.Keys[id] = base64.StdEncoding.EncodeToString(h.Seed)
			continue
		}
		cid := fresh("config")
		servers := []object{}
		for i, node := range entries {
			m, _ := rows[i].(object)
			if text(m, "id") != node.ID {
				return badArchive
			}
			sid := "server_" + node.ID
			meta := object{"id": sid, "name": label(m, node.Protocol), "type": strings.ToLower(node.Protocol), "enabled": enabled(m), "priority": m["priority"]}
			params := filterValues(func(k string) string { return text(obj(m, "parameters"), k) })
			delete(params, "type")
			delete(params, "security")
			a.Nodes[sid] = object{"id": sid, "compatibility_parameters": params, "name": meta["name"], "type": meta["type"], "outbound": node.outbound, "additional_outbounds": append([]json.RawMessage{}, node.extra...)}
			if flag(source, "archive") {
				if !present[sid] {
					meta["sourceId"] = text(source, "libraryId")
					meta["enabled"] = enabled(m) && enabled(source)
					reserve = append(reserve, meta)
				}
			} else {
				servers = append(servers, meta)
			}
			present[sid] = true
		}
		if flag(source, "archive") {
			continue
		}
		src := object{"id": cid, "sourceId": text(source, "libraryId"), "name": text(source, "name"), "kind": "static", "servers": servers, "enabled": enabled(source)}
		if !validFilters(source) {
			return badArchive
		}
		if len(list(source, "filters")) > 0 {
			src["filters"] = source["filters"]
		}
		if sub := text(source, "subscription"); sub != "" {
			src["kind"] = "url"
			a.Sources[cid] = sub
		} else if ref := text(source, "originalVless"); ref != "" {
			src["kind"] = "vless"
			a.Sources[cid] = ref
		} else if strings.HasPrefix(material, "vless://") && len(entries) == 1 && len(material) <= 8192 && !strings.ContainsAny(material, "\n\r\t") {
			src["kind"] = "vless"
			a.Sources[cid] = material
		}
		configs = append(configs, src)
	}
	if len(configs) > 100 {
		return badArchive
	}
	if len(reserve) > 0 {
		out["archive"] = reserve
	}
	if configs != nil {
		out["configs"] = configs
	}
	return nil
}
func toArchive(raw []byte) ([]byte, error) {
	var doc object
	if json.Unmarshal(raw, &doc) != nil {
		return nil, badArchive
	}
	if err := expandBindings(doc); err != nil {
		return nil, err
	}
	a := emptyArchive()
	a.Settings = obj(doc, "settings")
	if flag(doc, "databases") {
		var err error
		a.Databases, err = readDatabases()
		if err != nil {
			return nil, badArchive
		}
	}
	for key, v := range obj(doc, "geoNames") {
		name, ok := v.(string)
		if !ok || !geoPattern.MatchString(key) || label(object{"name": name}, "") == "" {
			return nil, badArchive
		}
		kind, code, _ := strings.Cut(key, ":")
		a.Geo = append(a.Geo, object{"id": fresh("geo"), "kind": kind, "code": code, "name": name, "sourceUrl": ""})
	}
	for _, item := range list(doc, "stored") {
		v, _ := item.(object)
		previous := len(a.Library)
		if a.addStored(text(v, "raw")) != nil {
			return nil, badArchive
		}
		if flag(doc, "sync") {
			if len(a.Library) > previous {
				a.Library[previous]["syncOrigin"] = text(v, "id")
			} else {
				a.Profiles[len(a.Profiles)-1]["syncOrigin"] = text(v, "id")
			}
		}
	}
	routes := map[string]object{}
	private := map[string]bool{}
	for _, item := range list(doc, "profiles") {
		p, _ := item.(object)
		if own := text(p, "privateRoute"); own != "" {
			private[own] = true
		}
	}
	for _, item := range list(doc, "profiles") {
		p, _ := item.(object)
		if text(p, "route") != text(p, "privateRoute") {
			delete(private, text(p, "route"))
		}
	}
	for _, item := range list(doc, "sets") {
		set, _ := item.(object)
		for _, key := range actions {
			if len(list(set, key)) > 500 {
				return nil, badArchive
			}
		}
		r := object{"id": fresh("route"), "syncOrigin": text(set, "id"), "name": text(set, "name"), "routing": a.writeRules(set)}
		routes[text(set, "id")] = r
		if !private[text(set, "id")] {
			a.Routes = append(a.Routes, r)
		}
	}
	for _, item := range list(doc, "profiles") {
		p, _ := item.(object)
		if a.addProfile(p, routes) != nil {
			return nil, badArchive
		}
	}
	// Share a selected binding's certificate bundle or subscription
	// reference. Library metadata and per-profile policy stay independent.
	bound := map[string]string{}
	for _, p := range a.Profiles {
		for _, c := range exportedConfigs(p) {
			if id := text(c, "sourceId"); id != "" {
				bound[id] = text(c, "id")
			}
		}
	}
	seen := map[string]bool{}
	for _, item := range list(doc, "library") {
		source, _ := item.(object)
		sid := text(source, "id")
		if !validID.MatchString(sid) || seen[sid] || flag(source, "archive") || label(source, "") == "" {
			return nil, badArchive
		}
		seen[sid] = true
		entry := object{"id": sid, "name": source["name"], "type": "subscription"}
		if text(source, "raw") == "[]" && text(source, "subscription") != "" && len(list(source, "servers")) == 0 {
			cid := fresh("config")
			a.Sources[cid] = text(source, "subscription")
			entry["configs"] = []object{{"id": cid, "kind": "url", "servers": []object{}}}
		} else if err := a.writeSources(entry, nil, []any{source}); err != nil {
			return nil, err
		}
		for _, c := range exportedConfigs(entry) {
			id, shared := text(c, "id"), bound[sid]
			if shared == "" {
				continue
			}
			if bundle, ok := a.Bundles[id]; ok && a.Bundles[shared] != nil && compact(bundle["files"]) == compact(a.Bundles[shared]["files"]) {
				c["id"] = shared
				delete(a.Bundles, id)
			} else if ref, ok := a.Sources[id]; ok && ref == a.Sources[shared] {
				c["id"] = shared
				delete(a.Sources, id)
			}
		}
		delete(entry, "customSourceId")
		a.Library = append(a.Library, entry)
	}
	if id := text(doc, "generalRoute"); id != "" || text(doc, "generalIcon") != "" || flag(doc, "generalAutoConnect") || len(list(doc, "generalChecks")) > 0 {
		var checks []object
		for _, v := range list(doc, "generalChecks") {
			checks = append(checks, exportCheck(v))
		}
		general := object{"id": "general", "type": "direct", "name": "Общий", "icon": text(doc, "generalIcon"), "autoConnect": flag(doc, "generalAutoConnect"), "routing": object{}}
		if len(checks) > 0 {
			general["accessChecks"] = checks
		}
		if r := routes[id]; r != nil {
			rules := obj(r, "routing")
			general["routing"] = object{"block": rules["block"], "geo": object{"block": obj(rules, "geo")["block"]}}
		}
		a.Profiles = append(a.Profiles, general)
	}
	if len(a.Library)+len(a.Profiles)+len(a.Routes)+len(a.Geo) == 0 && a.Settings == nil && a.Databases == nil || len(a.Library) > 4000 || len(a.Profiles) > 40 || len(a.Routes) > 1000 || len(a.Geo) > 200 {
		return nil, badArchive
	}
	if !flag(doc, "sync") {
		for _, rows := range [][]object{a.Profiles, a.Routes, a.Library} {
			for _, row := range rows {
				delete(row, "syncOrigin")
			}
		}
	}
	return json.Marshal(a)
}
func exportCheck(value any) object {
	encoded, _ := value.(string)
	s := sitecheck.Decode(encoded)
	row := object{"id": fresh("check"), "url": s.URL}
	if s.Service != "" {
		row["service"] = s.Service
	}
	if s.Policy() != sitecheck.Required {
		row["mode"] = s.Mode
	}
	return row
}
