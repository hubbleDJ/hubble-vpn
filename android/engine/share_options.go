package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

// These are the only auxiliary outbounds accepted by the desktop importer.
// Never forward an arbitrary sockopt or a user-supplied direct gateway.
func fragmentOptions(spec string) object {
	parts := strings.Split(spec, ",")
	if len(parts) < 3 || len(parts) > 4 {
		return nil
	}
	result := object{}
	for i, key := range []string{"length", "interval", "packets", "maxSplit"}[:len(parts)] {
		value := parts[i]
		result[key] = value
		if key == "packets" && value == "tlshello" {
			continue
		}
		items := strings.Split(value, "-")
		if len(items) > 2 {
			return nil
		}
		min := uint64(0)
		if key == "length" || key == "packets" {
			min = 1
		}
		for _, s := range items {
			n, err := strconv.ParseUint(s, 10, 31)
			if err != nil || n < min {
				return nil
			}
			min = n
		}
	}
	return result
}

func attachFragment(main object, fragment object) json.RawMessage {
	stream := obj(main, "streamSettings")
	hash := sha256.Sum256([]byte(compact(fragment)))
	tag := "fragment_" + hex.EncodeToString(hash[:12])
	stream["sockopt"] = object{"dialerProxy": tag}
	return json.RawMessage(compact(object{"tag": tag, "protocol": "freedom", "settings": object{"fragment": fragment}}))
}

func (n *descriptor) normalizeFragment(main object) bool {
	if len(n.extra) == 0 {
		return allowedSettings(main)
	}
	if len(n.extra) != 1 || text(main, "protocol") != "vless" {
		return false
	}
	stream := obj(main, "streamSettings")
	sock := obj(stream, "sockopt")
	var aux object
	if len(sock) != 1 || json.Unmarshal(n.extra[0], &aux) != nil || len(aux) != 3 ||
		text(aux, "protocol") != "freedom" || text(aux, "tag") == "" || text(aux, "tag") != text(sock, "dialerProxy") {
		return false
	}
	settings := obj(aux, "settings")
	frag := obj(settings, "fragment")
	if len(settings) != 1 || len(frag) < 3 || len(frag) > 4 {
		return false
	}
	spec := []string{text(frag, "length"), text(frag, "interval"), text(frag, "packets")}
	if len(frag) == 4 {
		spec = append(spec, text(frag, "maxSplit"))
	}
	valid := fragmentOptions(strings.Join(spec, ","))
	if valid == nil || compact(valid) != compact(frag) {
		return false
	}
	delete(stream, "sockopt")
	if !allowedSettings(main) {
		return false
	}
	n.extra[0] = attachFragment(main, valid)
	return true
}

func (n descriptor) outbounds() []json.RawMessage {
	return append([]json.RawMessage{n.outbound}, n.extra...)
}
func (n descriptor) storedOutbound() json.RawMessage {
	if len(n.extra) == 0 {
		return n.outbound
	}
	return json.RawMessage(compact(object{"outbounds": n.outbounds()}))
}

func vmessLink(raw string) (descriptor, error) {
	var data object
	token, _, _ := strings.Cut(raw, "#")
	if json.Unmarshal(decodeBase64(token), &data) != nil {
		return descriptor{}, unsupported
	}
	value := func(k, fallback string) string {
		if s := text(data, k); s != "" {
			return s
		}
		if n, ok := data[k].(float64); ok {
			return strconv.FormatFloat(n, 'f', -1, 64)
		}
		return fallback
	}
	network := value("net", "tcp")
	security := value("tls", "none")
	port, err := strconv.Atoi(value("port", ""))
	aid, bad := strconv.ParseUint(value("aid", "0"), 10, 16)
	if err != nil || bad != nil || network != "tcp" && network != "ws" || security != "tls" && security != "none" ||
		value("type", "none") != "none" || !allowedSettings(data) {
		return descriptor{}, unsafeConfig
	}
	host := text(data, "add")
	stream := object{"network": network, "security": security}
	if security == "tls" {
		stream["tlsSettings"] = object{"serverName": value("sni", value("host", host))}
	}
	if network == "ws" {
		stream["wsSettings"] = object{"path": value("path", "/"), "headers": object{"Host": value("host", host)}}
	}
	user := object{"id": text(data, "id"), "alterId": aid, "security": value("scy", "auto")}
	ep := object{"address": host, "port": port, "users": []object{user}}
	cfg := object{"protocol": "vmess", "streamSettings": stream, "settings": object{"vnext": []object{ep}}}
	return descriptor{Protocol: "VMESS", Name: shareLabel(text(data, "ps")), outbound: json.RawMessage(compact(cfg))}, nil
}

func ssLink(raw string) (descriptor, error) {
	body, name, _ := strings.Cut(raw, "#")
	if !strings.Contains(body, "@") {
		body = string(decodeBase64(body))
	}
	credentials, addr, ok := strings.Cut(body, "@")
	if !ok {
		return descriptor{}, unsupported
	}
	if !strings.Contains(credentials, ":") {
		credentials = string(decodeBase64(credentials))
	}
	method, password, ok := strings.Cut(credentials, ":")
	u, err := url.Parse("ss://" + addr)
	if !ok || method == "" || password == "" || err != nil || u.User != nil || u.RawQuery != "" || u.Path != "" && u.Path != "/" {
		return descriptor{}, unsafeConfig
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return descriptor{}, unsafeConfig
	}
	ep := object{"address": u.Hostname(), "port": port, "method": method, "password": password}
	cfg := object{"protocol": "shadowsocks", "settings": object{"servers": []object{ep}}}
	label, _ := url.PathUnescape(name)
	return descriptor{Protocol: "SHADOWSOCKS", Name: shareLabel(label), outbound: json.RawMessage(compact(cfg))}, nil
}

func shareLabel(s string) string {
	if len(s) > 120 || strings.ContainsAny(s, ":@\r\n?=") {
		return ""
	}
	return strings.TrimSpace(s)
}
