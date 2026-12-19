package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"hvpn/drivers/custom"
	"hvpn/drivers/openvpn"
	"hvpn/drivers/xray"
)

var unsupported = errors.New("Нужна ссылка VLESS, Hysteria2, Trojan, JSON Xray или конфигурация WireGuard с одним узлом.")
var unsafeConfig = errors.New("Параметры подключения не поддерживаются. Проверь транспорт, TLS и адрес сервера.")

type descriptor struct {
	ID, Name, Protocol string
	Parameters         map[string]string
	outbound           json.RawMessage
	extra              []json.RawMessage
	PreviousID         string `json:",omitempty"`
	home               *custom.Profile
	vpn                *openvpn.Bundle
	NeedsAuth          bool     `json:",omitempty"`
	Routes             []string `json:",omitempty"`
}
type object = map[string]any

func decodeBase64(s string) []byte {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, e := enc.DecodeString(s); e == nil {
			return b
		}
	}
	return nil
}

func parse(raw string) ([]descriptor, error) {
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if len(raw) == 0 || len(raw) > 2<<20 {
		return nil, unsupported
	}
	if !strings.ContainsAny(raw, ":{[") {
		raw = strings.TrimSpace(string(decodeBase64(strings.Join(strings.Fields(raw), ""))))
	}
	if strings.HasPrefix(raw, "[Interface]") || strings.Contains(raw, "\n[Interface]") {
		n, err := wireguard(raw)
		if err != nil {
			return nil, err
		}
		return []descriptor{n}, nil
	}
	var entries []descriptor
	if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") {
		var sets []json.RawMessage
		if raw[0] == '{' {
			sets = []json.RawMessage{[]byte(raw)}
		} else if json.Unmarshal([]byte(raw), &sets) != nil {
			return nil, unsupported
		}
		for _, b := range sets {
			var container struct{ Outbounds []json.RawMessage }
			if json.Unmarshal(b, &container) != nil {
				return nil, unsupported
			}
			if container.Outbounds == nil {
				container.Outbounds = []json.RawMessage{b}
			}
			fragments := map[string]json.RawMessage{}
			for _, raw := range container.Outbounds {
				var h struct{ Protocol, Tag string }
				if json.Unmarshal(raw, &h) != nil {
					return nil, unsupported
				}
				if h.Protocol == "freedom" && h.Tag != "" {
					if fragments[h.Tag] != nil {
						return nil, unsafeConfig
					}
					fragments[h.Tag] = raw
				}
			}
			for _, out := range container.Outbounds {
				var h struct{ Protocol, Tag string }
				if json.Unmarshal(out, &h) != nil {
					return nil, unsupported
				}
				if h.Protocol == "freedom" || h.Protocol == "blackhole" || h.Protocol == "dns" {
					continue
				}
				n := descriptor{Protocol: strings.ToUpper(h.Protocol), outbound: out}
				var data object
				if json.Unmarshal(out, &data) != nil {
					return nil, unsupported
				}
				if tag := text(obj(obj(data, "streamSettings"), "sockopt"), "dialerProxy"); tag != "" {
					n.extra = []json.RawMessage{fragments[tag]}
				}
				entries = append(entries, n)
			}
		}
	} else {
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			n, err := share(line)
			if err != nil {
				return nil, err
			}
			entries = append(entries, n)
		}
	}
	if len(entries) == 0 || len(entries) > 512 {
		return nil, unsupported
	}
	seen := make(map[string]bool)
	result := entries[:0]
	for _, n := range entries {
		if err := xray.Outbounds(n.outbounds()).Validate(); err != nil {
			return nil, unsafeConfig
		}
		var out object
		if json.Unmarshal(n.outbound, &out) != nil {
			return nil, unsafeConfig
		}
		if text(out, "protocol") == "hysteria" {
			// Validate above only accepts a v2 TLS client and an optional
			// Salamander UDP mask. Other transports still reject all masks.
			n.Protocol = "Hysteria2"
		} else if !n.normalizeFragment(out) {
			return nil, unsafeConfig
		}
		if n.Parameters == nil {
			stream := obj(out, "streamSettings")
			n.Parameters = filterValues(func(k string) string {
				if k == "type" {
					return text(stream, "network")
				}
				if k == "security" {
					return text(stream, k)
				}
				return ""
			})
			if n.Parameters["type"] == "" {
				n.Parameters["type"] = "tcp"
			}
			if n.Parameters["security"] == "" {
				n.Parameters["security"] = "none"
			}
		}
		delete(out, "tag")
		n.outbound, _ = json.Marshal(out)
		sum := sha256.Sum256(n.storedOutbound())
		n.ID = hex.EncodeToString(sum[:16])
		if seen[n.ID] {
			continue
		}
		seen[n.ID] = true
		if n.Name == "" {
			n.Name = n.Protocol + " " + strconv.Itoa(len(result)+1)
		}
		result = append(result, n)
	}
	return result, nil
}

// Never accept listeners, paths, arbitrary local socket options or disabled certificate checks.
func allowedSettings(item any) bool {
	switch v := item.(type) {
	case object:
		for k, value := range v {
			switch strings.ToLower(k) {
			case "allowinsecure", "insecure", "allowinsecureciphers":
				if value != false {
					return false
				}
			case "sockopt", "dialerproxy", "downloadsettings", "pinnedpeercertificatechainsha256", "echconfiglist", "masterkeylog", "keylog", "finalmask", "realitydest", "proxyprotocol", "proxysettings", "reverse":
				return false
			}
			if !allowedSettings(value) {
				return false
			}
		}
	case []any:
		for _, v := range v {
			if !allowedSettings(v) {
				return false
			}
		}
	}
	return true
}

func share(line string) (descriptor, error) {
	if strings.HasPrefix(line, "vmess://") {
		return vmessLink(line[8:])
	}
	if strings.HasPrefix(line, "ss://") {
		return ssLink(line[5:])
	}
	var d descriptor
	u, e := url.Parse(line)
	if e == nil && (u.Scheme == "hy2" || u.Scheme == "hysteria2") {
		return hysteria2Link(u)
	}
	if e != nil || (u.Scheme != "vless" && u.Scheme != "trojan") || u.User == nil || u.User.Username() == "" || u.Hostname() == "" {
		return d, unsupported
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1 || port > 65535 {
		return d, unsafeConfig
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil || q.Get("allowInsecure") == "1" || q.Get("allowInsecure") == "true" || q.Get("insecure") == "1" {
		return d, unsafeConfig
	}
	for _, v := range q {
		if len(v) != 1 {
			return d, unsafeConfig
		}
	}
	transport := q.Get("type")
	if transport == "" || transport == "raw" {
		transport = "tcp"
	}
	security := q.Get("security")
	if security == "" && u.Scheme == "trojan" {
		security = "tls"
	}
	if security == "" {
		security = "none"
	}
	stream := object{"network": transport, "security": security}
	host := q.Get("sni")
	if host == "" {
		host = u.Hostname()
	}
	switch security {
	case "tls":
		opts := object{"serverName": host}
		if fp := q.Get("fp"); fp != "" {
			opts["fingerprint"] = fp
		}
		if a := q.Get("alpn"); a != "" {
			opts["alpn"] = strings.Split(a, ",")
		}
		stream["tlsSettings"] = opts
	case "reality":
		if q.Get("pbk") == "" || q.Get("sni") == "" {
			return d, unsafeConfig
		}
		fp := q.Get("fp")
		if fp == "" {
			fp = "chrome"
		}
		stream["realitySettings"] = object{"serverName": host, "fingerprint": fp, "publicKey": q.Get("pbk"), "shortId": q.Get("sid"), "spiderX": q.Get("spx")}
	case "none":
		if u.Scheme == "trojan" {
			return d, unsafeConfig
		}
	default:
		return d, unsafeConfig
	}
	switch transport {
	case "tcp":
		if h := q.Get("headerType"); h != "" && h != "none" {
			return d, unsafeConfig
		}
	case "ws", "httpupgrade":
		stream[transport+"Settings"] = object{"host": q.Get("host"), "path": q.Get("path")}
	case "grpc":
		stream["grpcSettings"] = object{"serviceName": q.Get("serviceName"), "authority": q.Get("authority"), "multiMode": q.Get("mode") == "multi"}
	case "xhttp":
		opts := object{"path": q.Get("path"), "host": q.Get("host"), "mode": q.Get("mode")}
		if x := q.Get("extra"); x != "" {
			var extra object
			if len(x) > 16384 || json.Unmarshal([]byte(x), &extra) != nil {
				return d, unsafeConfig
			}
			opts["extra"] = extra
		}
		stream["xhttpSettings"] = opts
	default:
		return d, unsafeConfig
	}
	ep := object{"address": u.Hostname(), "port": port}
	var settings object
	if u.Scheme == "vless" {
		encryption := q.Get("encryption")
		if encryption == "" {
			encryption = "none"
		}
		ep["users"] = []object{{"id": u.User.Username(), "encryption": encryption, "flow": q.Get("flow")}}
		settings = object{"vnext": []object{ep}}
	} else {
		ep["password"] = u.User.Username()
		settings = object{"servers": []object{ep}}
	}
	d.Protocol = strings.ToUpper(u.Scheme)
	if len(u.Fragment) <= 120 && !strings.ContainsAny(u.Fragment, ":@\r\n?=") {
		d.Name = strings.TrimSpace(u.Fragment)
	}
	d.Parameters = filterValues(q.Get)
	d.Parameters["type"], d.Parameters["security"] = transport, security
	main := object{"protocol": u.Scheme, "settings": settings, "streamSettings": stream}
	if u.Scheme == "vless" && (q.Has("mux") || q.Has("muxConcurrency") || q.Has("fragment")) {
		old := sha256.Sum256([]byte(compact(main)))
		d.PreviousID = hex.EncodeToString(old[:16])
		if q.Has("mux") || q.Has("muxConcurrency") {
			enable := strings.ToLower(q.Get("mux"))
			concurrency := 8
			if q.Has("muxConcurrency") {
				concurrency, e = strconv.Atoi(q.Get("muxConcurrency"))
			}
			if e != nil || concurrency < -1 || concurrency > 1024 || enable != "" && enable != "true" && enable != "false" && enable != "1" && enable != "0" {
				return d, unsafeConfig
			}
			main["mux"] = object{"enabled": enable == "true" || enable == "1", "concurrency": concurrency}
		}
		if settings := fragmentOptions(q.Get("fragment")); settings != nil {
			d.extra = []json.RawMessage{attachFragment(main, settings)}
		}
	}
	d.outbound, _ = json.Marshal(main)
	return d, nil
}

func wireguard(raw string) (descriptor, error) {
	var d descriptor
	invalid := errors.New("Нужен WireGuard с одним Peer, IPv4, DNS и AllowedIPs. Проверь ключи и Endpoint.")
	section := ""
	fields := map[string]string{}
	seen := map[string]bool{}
	for _, s := range strings.Split(raw, "\n") {
		s = strings.TrimSpace(strings.SplitN(s, "#", 2)[0])
		if s == "" {
			continue
		}
		if s == "[Interface]" || s == "[Peer]" {
			if seen[s] {
				return d, invalid
			}
			seen[s] = true
			section = s
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		k = strings.TrimSpace(k)
		if !ok || fields[k] != "" {
			return d, invalid
		}
		switch section + k {
		case "[Interface]Address", "[Interface]PrivateKey", "[Interface]DNS", "[Interface]MTU", "[Interface]ListenPort",
			"[Peer]PublicKey", "[Peer]Endpoint", "[Peer]AllowedIPs", "[Peer]PersistentKeepalive", "[Peer]PresharedKey":
		default:
			return d, invalid
		}
		fields[k] = strings.TrimSpace(v)
	}
	host, port, e := net.SplitHostPort(fields["Endpoint"])
	if e != nil {
		return d, invalid
	}
	p, _ := strconv.Atoi(port)
	var ip, dns string
	for _, a := range strings.Split(fields["Address"], ",") {
		addr, e := netip.ParseAddr(strings.SplitN(strings.TrimSpace(a), "/", 2)[0])
		if e == nil && addr.Is4() {
			ip = addr.String()
			break
		}
	}
	for _, a := range strings.Split(fields["DNS"], ",") {
		addr, e := netip.ParseAddr(strings.TrimSpace(a))
		if e == nil && addr.Is4() {
			dns = addr.String()
			break
		}
	}
	var allowed []netip.Prefix
	for _, a := range strings.Split(fields["AllowedIPs"], ",") {
		prefix, e := netip.ParsePrefix(strings.TrimSpace(a))
		if e != nil {
			return d, invalid
		}
		if prefix.Addr().Is4() {
			allowed = append(allowed, prefix.Masked())
		}
	}
	if len(allowed) == 0 {
		return d, invalid
	}
	seed, e := base64.StdEncoding.DecodeString(fields["PrivateKey"])
	if e != nil {
		return d, invalid
	}
	profile := custom.Profile{Kind: custom.Home, AllowedIPs: allowed, Seed: seed, Settings: custom.Settings{Host: host, Port: p, IP: ip, DNS: dns, Key: fields["PublicKey"]}}
	if value, ok := fields["MTU"]; ok {
		mtu, err := strconv.Atoi(value)
		if err != nil || mtu == 0 {
			return d, invalid
		}
		profile.MTU = mtu
	}
	if value, ok := fields["PersistentKeepalive"]; ok {
		keepalive, err := strconv.Atoi(value)
		if err != nil {
			return d, invalid
		}
		profile.Keepalive = &keepalive
	}
	if _, e := profile.Node(); e != nil {
		return d, invalid
	}
	if fields["PresharedKey"] != "" {
		key, e := base64.StdEncoding.DecodeString(fields["PresharedKey"])
		if e != nil || len(key) != 32 {
			return d, invalid
		}
		profile.PresharedKey = key
	}
	sum := sha256.Sum256([]byte(raw))
	d.ID = hex.EncodeToString(sum[:16])
	d.Name = "WireGuard"
	d.Protocol = "WireGuard"
	d.home = &profile
	d.Parameters = publicInfo(&profile)
	return d, nil
}
