// Package links decodes untrusted subscription material without network access.
package links

import (
	"encoding/json"
	"io"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
	"hvpn/core"
)

type Report struct {
	Total, Duplicates int
	Families          map[string]int
	Skipped           []Issue
}
type Issue struct {
	Index  int
	Reason string
}

// Never echo untrusted option names, address fragments or library errors.
func unsupportedReason(line string) string {
	scheme, _, _ := strings.Cut(line, ":")
	switch strings.ToLower(scheme) {
	case "globalprotect", "gp", "fortinet", "fortisslvpn", "pulse", "juniper", "ivanti", "f5", "openconnect":
		return "Шлюз требует отдельного режима OpenConnect. В этой сборке доступен только базовый Cisco CSTP."
	case "sstp", "l2tp":
		return "В этой сборке нет отдельного PPP-туннеля."
	case "pptp", "ikev1", "xauth":
		return "Этот устаревший способ входа не поддерживается."
	case "shadowtls":
		return "ShadowTLS требует связанного выхода. Цепочка не поддерживается."
	case "masque":
		return "Не задан поддерживаемый туннель IP. CONNECT-UDP не заменяет TCP."
	case "ssr":
		return "ShadowsocksR не поддерживается. Это не Shadowsocks 2022."
	case "mieru", "snell", "shadowquic":
		return "В этой сборке нет совместимого драйвера."
	case "vpn":
		return "Для ссылки Amnezia выбери WireGuard. Нужен полный .conf с одним Peer."
	case "wireguard", "wg", "ssh", "openvpn", "ikev2":
		return "Нужен отдельный профиль. Выбери тип подключения вручную."
	}
	return ""
}

func Parse(raw string) ([]Entry, Report, error) {
	report := Report{Families: map[string]int{}}
	if len(raw) > 2<<20 {
		return nil, report, Unsafe
	}
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if !strings.ContainsAny(raw, ":[{") {
		raw = strings.TrimSpace(string(decodeBase64(strings.Join(strings.Fields(raw), ""))))
	}
	if raw == "" || !utf8.ValidString(raw) || strings.HasPrefix(raw, "<") {
		return nil, report, Unsupported
	}
	var inputs []string
	var index []int
	expanded := 0
	add := func(x string, i int) { inputs = append(inputs, x); index = append(index, i) }
	switch {
	case raw[0] == '{' || raw[0] == '[':
		var root any
		if json.Unmarshal([]byte(raw), &root) != nil || !bounded(root, 0) {
			return nil, report, Unsafe
		}
		sets, ok := root.([]any)
		if !ok {
			sets = []any{root}
		}
		for _, v := range sets {
			m, _ := v.(object)
			if list, ok := m["outbounds"].([]any); ok {
				aux := make(map[string]object)
				for _, entry := range list {
					h, _ := entry.(object)
					if tag := text(h, "tag"); tag != "" {
						// Ambiguous tags cannot be resolved safely. A shared
						// auxiliary outbound must not multiply the input limit.
						if _, dup := aux[tag]; dup {
							aux[tag] = nil
						} else if text(h, "protocol") == "freedom" {
							aux[tag] = h
						} else {
							aux[tag] = nil
						}
					}
				}
				for i, entry := range list {
					h, _ := entry.(object)
					if slices.Contains([]string{"blackhole", "dns", "freedom"}, text(h, "protocol")) {
						continue
					}
					if h["type"] != nil {
						add(convert(h, false), i+1)
						continue
					}
					tag := text(obj(obj(h, "streamSettings"), "sockopt"), "dialerProxy")
					nodes := []any{h}
					if tag != "" {
						if aux[tag] == nil {
							add("", i+1)
							continue
						}
						expanded += len(compact(aux[tag]))
						if expanded > 2<<20 {
							return nil, report, Unsafe
						}
						nodes = append(nodes, aux[tag])
					}
					add(compact(object{"outbounds": nodes}), i+1)
				}
			} else if list, ok := m["proxies"].([]any); ok {
				for i, row := range list {
					item, _ := row.(object)
					add(convert(item, true), i+1)
				}
			} else if m["type"] != nil && m["protocol"] == nil {
				add(convert(m, false), len(inputs)+1)
			} else {
				add(compact(v), len(inputs)+1)
			}
		}
	case strings.HasPrefix(raw, "proxies:") || strings.Contains(raw, "\nproxies:"):
		var doc yaml.Node
		dec := yaml.NewDecoder(strings.NewReader(raw))
		if dec.Decode(&doc) != nil || dec.Decode(new(yaml.Node)) != io.EOF || !safeYAML(&doc, 0) {
			return nil, report, Unsafe
		}
		var src struct {
			Proxies []object `yaml:"proxies"`
		}
		if doc.Decode(&src) != nil {
			return nil, report, Unsafe
		}
		for i, row := range src.Proxies {
			add(convert(row, true), i+1)
		}
	default:
		for i, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			add(line, i+1)
			if len(inputs) > 2000 {
				return nil, report, Unsafe
			}
		}
	}
	if len(inputs) > 2000 {
		return nil, report, Unsafe
	}
	report.Total = len(inputs)
	var result []Entry
	seen := map[string]bool{}
	for i, line := range inputs {
		entries, err := parseItem(line)
		if err != nil || len(entries) != 1 {
			reason := "Неизвестный протокол или формат"
			if err == Unsafe || line == "" {
				reason = "Недопустимые параметры или зависимый выход"
			}
			if detail := unsupportedReason(line); detail != "" {
				reason = detail
			}
			report.Skipped = append(report.Skipped, Issue{index[i], reason})
			continue
		}
		entry := entries[0]
		if entry.Name == "" {
			entry.Name = entry.Protocol + " " + strconv.Itoa(index[i])
		}
		if entry.Family == "cstp" && len(inputs) != 1 {
			report.Skipped = append(report.Skipped, Issue{index[i], "Для Cisco нужен отдельный источник и ручной вход."})
			continue
		}
		if seen[entry.ID] {
			report.Duplicates++
			continue
		}
		seen[entry.ID] = true
		report.Families[entry.Protocol]++
		result = append(result, entry)
	}
	if len(result) == 0 {
		if len(inputs) == 1 && inputs[0] != "" {
			_, err := parseItem(inputs[0])
			if err != nil {
				return nil, report, err
			}
		}
		return nil, report, Unsafe
	}
	return result, report, nil
}
func bounded(v any, level int) bool {
	if level > 24 {
		return false
	}
	switch v := v.(type) {
	case object:
		for _, c := range v {
			if !bounded(c, level+1) {
				return false
			}
		}
	case []any:
		if len(v) > 2000 {
			return false
		}
		for _, c := range v {
			if !bounded(c, level+1) {
				return false
			}
		}
	}
	return true
}
func safeYAML(n *yaml.Node, d int) bool {
	if d > 24 || n.Kind == yaml.AliasNode || n.Anchor != "" || len(n.Content) > 4000 {
		return false
	}
	for _, c := range n.Content {
		if !safeYAML(c, d+1) {
			return false
		}
	}
	return true
}
func keysOnly(m object, keys string) bool {
	for k := range m {
		if !slices.Contains(strings.Fields(keys), k) {
			return false
		}
	}
	return true
}

// Translate a deliberately limited provider subset. Unsupported routing,
// detours, TLS overrides or plugin fields reject that entry as a unit.
func convert(m object, clash bool) string {
	if !keysOnly(m, "type name tag server port server_port username password uuid cipher method tls sni servername network transport flow security alterId alter_id udp alpn ws-opts grpc-opts client-fingerprint skip-cert-verify version") {
		return ""
	}
	kind := text(m, "type")
	switch kind {
	case "ss":
		kind = "shadowsocks"
	case "socks":
		kind = "socks5"
	case "tuic":
		kind = "tuic5"
	case "hysteria2":
		kind = "hy2"
	}
	if _, ok := core.CapabilityFor(kind); !ok {
		return ""
	}
	if v := m["skip-cert-verify"]; v != nil && v != false {
		return ""
	}
	server := text(m, "server")
	port := m["server_port"]
	name := text(m, "tag")
	if clash {
		port = m["port"]
		name = text(m, "name")
	}
	n, err := strconv.Atoi(compact(port))
	if err != nil || n < 1 || n > 65535 || server == "" {
		return ""
	}
	tls := obj(m, "tls")
	if !keysOnly(tls, "enabled server_name alpn insecure") || tls["insecure"] != nil && tls["insecure"] != false {
		return ""
	}
	secure := m["tls"] == true || tls["enabled"] == true || clash && kind == "trojan" && m["tls"] == nil
	if m["tls"] != nil && tls == nil && m["tls"] != true && m["tls"] != false {
		return ""
	}
	if kind == "http" && secure {
		kind = "https"
	}
	if (kind == "socks5" && m["version"] != nil && text(m, "version") != "5" && compact(m["version"]) != "5") ||
		(kind != "socks5" && kind != "tuic5" && m["version"] != nil) ||
		(m["udp"] != nil && m["udp"] != true) {
		return ""
	}
	if kind == "socks5" && secure || kind == "tuic5" && m["version"] != nil && compact(m["version"]) != "5" {
		return ""
	}
	q := url.Values{}
	sni := text(tls, "server_name")
	if clash {
		sni = text(m, "servername")
		if sni == "" {
			sni = text(m, "sni")
		}
	}
	if sni != "" {
		q.Set("sni", sni)
	}
	alpn := tls["alpn"]
	if clash {
		alpn = m["alpn"]
	}
	if alpn != nil {
		list, ok := alpn.([]any)
		if !ok {
			return ""
		}
		var names []string
		for _, v := range list {
			name, ok := v.(string)
			if !ok || name == "" {
				return ""
			}
			names = append(names, name)
		}
		q.Set("alpn", strings.Join(names, ","))
	}
	transport := obj(m, "transport")
	if !keysOnly(transport, "type path headers service_name") || m["transport"] != nil && transport == nil {
		return ""
	}
	network := text(transport, "type")
	if clash {
		network = text(m, "network")
	}
	if m["ws-opts"] != nil && network != "ws" || m["grpc-opts"] != nil && network != "grpc" ||
		m["flow"] != nil && kind != "vless" || (kind == "http" || kind == "socks5") && len(q) != 0 {
		return ""
	}
	if network == "grpc" && (!keysOnly(obj(m, "grpc-opts"), "grpc-service-name") || !keysOnly(transport, "type service_name")) {
		return ""
	}
	if network != "ws" && network != "grpc" && !keysOnly(transport, "type") {
		return ""
	}
	key := text(m, "password")
	id := text(m, "uuid")
	u := url.URL{Scheme: kind, Host: net.JoinHostPort(server, strconv.Itoa(n)), Fragment: name}
	switch kind {
	case "vless", "trojan", "vmess":
		if kind == "vless" || kind == "vmess" {
			if id == "" {
				return ""
			}
			u.User = url.User(id)
		} else {
			u.User = url.User(key)
		}
		if secure {
			q.Set("security", "tls")
		} else {
			q.Set("security", "none")
		}
		if network != "" {
			q.Set("type", network)
		}
		if network == "ws" {
			if clash {
				transport = obj(m, "ws-opts")
			}
			if !keysOnly(transport, "type path headers") || !keysOnly(obj(transport, "headers"), "Host") {
				return ""
			}
			q.Set("host", text(obj(transport, "headers"), "Host"))
			q.Set("path", text(transport, "path"))
		} else if network == "grpc" {
			service := text(transport, "service_name")
			if clash {
				service = text(obj(m, "grpc-opts"), "grpc-service-name")
			}
			q.Set("serviceName", service)
		} else if network != "" && network != "tcp" {
			return ""
		}
		if v := text(m, "flow"); v != "" {
			q.Set("flow", v)
		}
		if v := text(m, "client-fingerprint"); v != "" {
			q.Set("fp", v)
		}
		if kind == "vmess" {
			if network == "grpc" || alpn != nil || q.Has("fp") {
				return ""
			}
			aid := m["alter_id"]
			cipher := text(m, "security")
			if clash {
				aid = m["alterId"]
				cipher = text(m, "cipher")
			}
			return encodeVMess(object{"add": server, "port": n, "id": id, "aid": aid, "scy": cipher, "ps": name, "net": network, "tls": q.Get("security"), "host": q.Get("host"), "sni": sni, "path": q.Get("path")})
		}
	case "shadowsocks":
		if secure || network != "" && network != "tcp" {
			return ""
		}
		method := text(m, "method")
		if clash {
			method = text(m, "cipher")
		}
		return compact(object{"protocol": kind, "tag": name, "settings": object{"servers": []object{{"address": server, "port": n, "method": method, "password": key}}}})
	default:
		if network != "" && network != "tcp" || m["tls"] == false && (kind == "tuic5" || kind == "anytls" || kind == "hy2") {
			return ""
		}
		switch kind {
		case "tuic5":
			u.Scheme = "tuic"
			u.User = url.UserPassword(id, key)
		case "hy2", "anytls":
			u.User = url.User(key)
		case "naive", "trusttunnel", "socks5", "http", "https":
			if kind == "naive" {
				u.Scheme = "naive+https"
			}
			if m["username"] != nil || key != "" {
				u.User = url.UserPassword(text(m, "username"), key)
			}
		default:
			return ""
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}
