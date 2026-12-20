package links

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hvpn/core"
	"hvpn/drivers/proxy"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"hvpn/drivers/xray"
)

var Unsupported = errors.New("Нужна ссылка VLESS, Hysteria2, Trojan, JSON Xray или конфигурация WireGuard с одним узлом.")
var Unsafe = errors.New("Параметры подключения не поддерживаются. Проверь транспорт, TLS и адрес сервера.")

type Entry struct {
	Family, Transport  string
	ID, Name, Protocol string
	Parameters         map[string]string
	Outbound           json.RawMessage
	Extra              []json.RawMessage
	PreviousID         string `json:",omitempty"`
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

func parseItem(raw string) ([]Entry, error) {
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if len(raw) == 0 || len(raw) > 2<<20 {
		return nil, Unsupported
	}
	if !strings.ContainsAny(raw, ":{[") {
		raw = strings.TrimSpace(string(decodeBase64(strings.Join(strings.Fields(raw), ""))))
	}
	var entries []Entry
	if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") {
		var sets []json.RawMessage
		if raw[0] == '{' {
			sets = []json.RawMessage{[]byte(raw)}
		} else if json.Unmarshal([]byte(raw), &sets) != nil {
			return nil, Unsupported
		}
		for _, b := range sets {
			var container struct{ Outbounds []json.RawMessage }
			if json.Unmarshal(b, &container) != nil {
				return nil, Unsupported
			}
			if container.Outbounds == nil {
				container.Outbounds = []json.RawMessage{b}
			}
			fragments := map[string]json.RawMessage{}
			for _, raw := range container.Outbounds {
				var h struct{ Protocol, Tag string }
				if json.Unmarshal(raw, &h) != nil {
					return nil, Unsupported
				}
				if h.Protocol == "freedom" && h.Tag != "" {
					if fragments[h.Tag] != nil {
						return nil, Unsafe
					}
					fragments[h.Tag] = raw
				}
			}
			for _, out := range container.Outbounds {
				var h struct{ Protocol, Tag string }
				if json.Unmarshal(out, &h) != nil {
					return nil, Unsupported
				}
				if h.Protocol == "freedom" || h.Protocol == "blackhole" || h.Protocol == "dns" {
					continue
				}
				n := Entry{Protocol: strings.ToUpper(h.Protocol), Outbound: out}
				var data object
				if json.Unmarshal(out, &data) != nil {
					return nil, Unsupported
				}
				if tag := text(obj(obj(data, "streamSettings"), "sockopt"), "dialerProxy"); tag != "" {
					n.Extra = []json.RawMessage{fragments[tag]}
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
		return nil, Unsupported
	}
	seen := make(map[string]bool)
	result := entries[:0]
	for _, n := range entries {
		if err := xray.Outbounds(n.outbounds()).Validate(); err != nil {
			return nil, Unsafe
		}
		var out object
		if json.Unmarshal(n.Outbound, &out) != nil {
			return nil, Unsafe
		}
		validated := xray.Outbounds(n.outbounds())
		n.Family = validated.Family()
		if n.Family == "cstp" {
			if r, ok := validated.Remote(); !ok {
				return nil, Unsafe
			} else {
				n.Name = net.JoinHostPort(r.Settings.Address, strconv.Itoa(r.Settings.Port))
			}
		}
		if cap, ok := core.CapabilityFor(n.Family); ok && (cap.Driver == "remote" || n.Family == "ss2022") {
			n.Protocol = cap.Name
		}
		if n.Name == "" {
			n.Name = shareLabel(text(out, "tag"))
		}
		if n.Family != "cstp" && containsCredential(out, n.Name) {
			n.Name = ""
		}
		n.Transport = validated.Transport()
		if text(out, "protocol") == "hysteria" {
			// Validate above only accepts a v2 TLS client and an optional
			// Salamander UDP mask. Other transports still reject all masks.
			n.Protocol = "Hysteria2"
		} else if !n.normalizeFragment(out) {
			return nil, Unsafe
		}
		if n.Parameters == nil {
			stream := obj(out, "streamSettings")
			n.Parameters = FilterValues(func(k string) string {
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
		n.Outbound, _ = json.Marshal(out)
		sum := sha256.Sum256(n.storedOutbound())
		n.ID = hex.EncodeToString(sum[:16])
		if seen[n.ID] {
			continue
		}
		seen[n.ID] = true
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

func share(line string) (Entry, error) {
	if strings.HasPrefix(line, "vmess://") {
		return vmessLink(line[8:])
	}
	if strings.HasPrefix(line, "ss://") {
		return ssLink(line[5:])
	}
	var d Entry
	u, e := url.Parse(line)
	if e == nil {
		switch u.Scheme {
		case "anyconnect", "naive+https", "trusttunnel", "hysteria", "hy1", "tuic4", "tuic", "tuic5", "anytls", "socks", "socks5", "http", "https":
			remote, err := proxy.ParseRemote(line)
			if err != nil {
				return d, Unsafe
			}
			cap, _ := core.CapabilityFor(remote.Protocol)
			name := shareLabel(u.Fragment)
			for _, v := range []string{remote.Settings.Password, remote.Settings.User} {
				if v != "" && strings.Contains(name, v) {
					name = ""
				}
			}
			return Entry{Name: name, Protocol: cap.Name, Outbound: json.RawMessage(compact(remote))}, nil
		}
	}
	if e == nil && (u.Scheme == "hy2" || u.Scheme == "hysteria2") {
		return hysteria2Link(u)
	}
	if e != nil || (u.Scheme != "vless" && u.Scheme != "trojan") || u.User == nil || u.User.Username() == "" || u.Hostname() == "" {
		return d, Unsupported
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1 || port > 65535 {
		return d, Unsafe
	}
	q, e := url.ParseQuery(u.RawQuery)
	if _, pair := u.User.Password(); e != nil || pair || (u.Path != "" && u.Path != "/") {
		return d, Unsafe
	}
	for k, v := range q {
		switch k {
		case "allowInsecure", "insecure":
			if v[0] != "0" && v[0] != "false" {
				return d, Unsafe
			}
		case "security", "type", "headerType", "fp", "alpn", "sni", "pbk", "sid", "spx", "host", "path", "serviceName", "authority", "mode", "extra", "encryption", "flow", "mux", "muxConcurrency", "fragment", "x-durev-type", "x-durev-block", "x-durev-prio", "x-durev-sni-change", "x-durev-fixed", "concurrency":
		default:
			return d, Unsafe
		}
		if len(v) != 1 {
			return d, Unsafe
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
			return d, Unsafe
		}
		fp := q.Get("fp")
		if fp == "" {
			fp = "chrome"
		}
		stream["realitySettings"] = object{"serverName": host, "fingerprint": fp, "publicKey": q.Get("pbk"), "shortId": q.Get("sid"), "spiderX": q.Get("spx")}
	case "none":
		if u.Scheme == "trojan" {
			return d, Unsafe
		}
	default:
		return d, Unsafe
	}
	switch transport {
	case "kcp":
		if q.Get("headerType") != "" && q.Get("headerType") != "none" {
			return d, Unsafe
		}
		stream["kcpSettings"] = object{}
	case "tcp":
		if h := q.Get("headerType"); h != "" && h != "none" {
			return d, Unsafe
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
				return d, Unsafe
			}
			opts["extra"] = extra
		}
		stream["xhttpSettings"] = opts
	default:
		return d, Unsafe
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
	d.Name = safeShareName(u, q)
	d.Parameters = FilterValues(q.Get)
	// A present, masked parameter is distinguishable from an absent one.
	for _, k := range providerParameters {
		if q.Has(k) && d.Parameters[k] == "" {
			d.Parameters[k] = ""
		}
	}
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
				return d, Unsafe
			}
			main["mux"] = object{"enabled": enable == "true" || enable == "1", "concurrency": concurrency}
		}
		if settings := FragmentOptions(q.Get("fragment")); settings != nil {
			d.Extra = []json.RawMessage{attachFragment(main, settings)}
		}
	}
	d.Outbound, _ = json.Marshal(main)
	return d, nil
}

func hysteria2Link(u *url.URL) (Entry, error) {
	var empty Entry
	q, err := url.ParseQuery(u.RawQuery)
	host := u.Hostname()
	if err != nil || host == "" || strings.HasSuffix(u.Host, ":") || (u.Path != "" && u.Path != "/") {
		return empty, Unsafe
	}
	for key, values := range q {
		if len(values) != 1 {
			return empty, Unsafe
		}
		switch key {
		case "sni", "obfs", "obfs-password", "pinSHA256":
		case "alpn":
			if values[0] != "h3" {
				return empty, Unsafe
			}
		case "insecure", "allowInsecure":
			if values[0] != "0" && !strings.EqualFold(values[0], "false") {
				return empty, Unsafe
			}
		default:
			return empty, Unsafe
		}
	}
	port := 443
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return empty, Unsafe
		}
	}
	auth := u.User.Username()
	password, hasPassword := u.User.Password()
	if hasPassword {
		auth += ":" + password
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = host
	}
	if strings.Contains(sni, ":") && net.ParseIP(sni) == nil {
		return empty, Unsafe
	}
	tls := object{"serverName": sni, "alpn": []string{"h3"}}
	if q.Has("pinSHA256") {
		pin := strings.ReplaceAll(q.Get("pinSHA256"), ":", "")
		if b, err := hex.DecodeString(pin); err != nil || len(b) != 32 {
			return empty, Unsafe
		}
		tls["pinnedPeerCertSha256"] = strings.ToLower(pin)
	}
	stream := object{"network": "hysteria", "security": "tls", "tlsSettings": tls,
		"hysteriaSettings": object{"version": 2, "auth": auth}}
	obfs := q.Get("obfs-password")
	if q.Has("obfs") || q.Has("obfs-password") {
		if q.Get("obfs") != "salamander" || obfs == "" {
			return empty, Unsafe
		}
		stream["finalmask"] = object{"udp": []object{{"type": "salamander", "settings": object{"password": obfs}}}}
	}
	name := shareLabel(u.Fragment)
	for _, s := range []string{auth, u.User.Username(), password, obfs, q.Get("pinSHA256")} {
		if s != "" && strings.Contains(name, s) {
			name = ""
			break
		}
	}
	cfg := object{"protocol": "hysteria", "settings": object{"version": 2, "address": host, "port": port}, "streamSettings": stream}
	return Entry{Name: name, Protocol: "Hysteria2", Outbound: []byte(compact(cfg))}, nil
}

// These are the only auxiliary outbounds accepted by the desktop importer.
// Never forward an arbitrary sockopt or a user-supplied direct gateway.
func FragmentOptions(spec string) object {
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

func (n *Entry) normalizeFragment(main object) bool {
	if len(n.Extra) == 0 {
		return allowedSettings(main)
	}
	if len(n.Extra) != 1 || text(main, "protocol") != "vless" {
		return false
	}
	stream := obj(main, "streamSettings")
	sock := obj(stream, "sockopt")
	var aux object
	if len(sock) != 1 || json.Unmarshal(n.Extra[0], &aux) != nil || len(aux) != 3 ||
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
	valid := FragmentOptions(strings.Join(spec, ","))
	if valid == nil || compact(valid) != compact(frag) {
		return false
	}
	delete(stream, "sockopt")
	if !allowedSettings(main) {
		return false
	}
	n.Extra[0] = attachFragment(main, valid)
	return true
}

func (n Entry) outbounds() []json.RawMessage {
	return append([]json.RawMessage{n.Outbound}, n.Extra...)
}
func (n Entry) storedOutbound() json.RawMessage {
	if len(n.Extra) == 0 {
		return n.Outbound
	}
	return json.RawMessage(compact(object{"outbounds": n.outbounds()}))
}

func vmessLink(raw string) (Entry, error) {
	var data object
	token, _, _ := strings.Cut(raw, "#")
	if json.Unmarshal(decodeBase64(token), &data) != nil {
		return Entry{}, Unsupported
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
		return Entry{}, Unsafe
	}
	host := text(data, "add")
	stream := object{"network": network, "security": security}
	if security == "tls" {
		tls := object{"serverName": value("sni", value("host", host))}
		if fp := text(data, "fp"); fp != "" {
			tls["fingerprint"] = fp
		}
		if alpn := text(data, "alpn"); alpn != "" {
			tls["alpn"] = strings.Split(alpn, ",")
		}
		stream["tlsSettings"] = tls
	}
	if network == "ws" {
		stream["wsSettings"] = object{"path": value("path", "/"), "headers": object{"Host": value("host", host)}}
	}
	user := object{"id": text(data, "id"), "alterId": aid, "security": value("scy", "auto")}
	ep := object{"address": host, "port": port, "users": []object{user}}
	cfg := object{"protocol": "vmess", "streamSettings": stream, "settings": object{"vnext": []object{ep}}}
	return Entry{Protocol: "VMESS", Name: shareLabel(text(data, "ps")), Outbound: json.RawMessage(compact(cfg))}, nil
}

func ssLink(raw string) (Entry, error) {
	body, name, _ := strings.Cut(raw, "#")
	if !strings.Contains(body, "@") {
		body = string(decodeBase64(body))
	}
	credentials, addr, ok := strings.Cut(body, "@")
	if !ok {
		return Entry{}, Unsupported
	}
	if !strings.Contains(credentials, ":") {
		credentials = string(decodeBase64(credentials))
	} else {
		decoded, err := url.PathUnescape(credentials)
		if err != nil {
			return Entry{}, Unsafe
		}
		credentials = decoded
	}
	method, password, ok := strings.Cut(credentials, ":")
	u, err := url.Parse("ss://" + addr)
	if !ok || method == "" || password == "" || err != nil || u.User != nil || u.RawQuery != "" || u.Path != "" && u.Path != "/" {
		return Entry{}, Unsafe
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return Entry{}, Unsafe
	}
	ep := object{"address": u.Hostname(), "port": port, "method": method, "password": password}
	cfg := object{"protocol": "shadowsocks", "settings": object{"servers": []object{ep}}}
	label, _ := url.PathUnescape(name)
	return Entry{Protocol: "SHADOWSOCKS", Name: shareLabel(label), Outbound: json.RawMessage(compact(cfg))}, nil
}

// Avoid reflecting credential material repeated by an untrusted provider in a label.
func containsCredential(v any, label string) bool {
	if label == "" {
		return false
	}
	switch m := v.(type) {
	case object:
		for k, x := range m {
			switch strings.ToLower(k) {
			case "id", "password", "auth", "user", "uuid", "token", "privatekey", "key":
				if s, ok := x.(string); ok && s != "" && strings.Contains(label, s) {
					return true
				}
			}
			if containsCredential(x, label) {
				return true
			}
		}
	case []any:
		for _, x := range m {
			if containsCredential(x, label) {
				return true
			}
		}
	}
	return false
}
func shareLabel(s string) string {
	if len(s) > 120 || strings.ContainsAny(s, ":@\r\n?=") {
		return ""
	}
	return strings.TrimSpace(s)
}

var providerParameters = []string{"x-durev-prio", "x-durev-sni-change", "x-durev-fixed", "concurrency", "x-durev-block", "x-durev-type"}
var publicPriority = regexp.MustCompile("^-?[0-9]{1,3}$")
var publicConcurrency = regexp.MustCompile("^[0-9]{1,3}$")

// A label can repeat a credential or a private option. Exempt a short number
// only in its public field, even if another option holds the same number.
func safeShareName(u *url.URL, q url.Values) string {
	name := shareLabel(u.Fragment)
	if name == "" {
		return ""
	}
	private := []string{u.User.Username(), u.Hostname()}
	for k := range q {
		v := q.Get(k)
		if v == "" {
			continue
		}
		if u.Scheme == "vless" {
			switch k {
			case "type", "security":
				if publicFilterValues[k].MatchString(v) {
					continue
				}
			case "encryption", "headerType":
				if v == "none" {
					continue
				}
				if k == "encryption" {
					for i, part := range strings.Split(v, ".") {
						if i >= 3 && len(part) >= 20 {
							private = append(private, part)
						}
					}
				}
			case "x-durev-prio":
				if publicPriority.MatchString(v) {
					continue
				}
			case "concurrency":
				if publicConcurrency.MatchString(v) {
					continue
				}
			}
		}
		private = append(private, v)
	}
	sort.Slice(private, func(i, j int) bool { return len(private[i]) > len(private[j]) })
	var pairs []string
	for _, v := range private {
		if v != "" && strings.Contains(name, v) {
			pairs = append(pairs, v, "<redacted>")
		}
	}
	if len(pairs) == 0 {
		return name
	}
	return strings.NewReplacer(pairs...).Replace(name)
}

// Never expose arbitrary URI parameters (including credentials and paths).
var publicFilterValues = map[string]*regexp.Regexp{
	"x-durev-block": regexp.MustCompile("(?i)^(autoloca|bridge|regular|russian|torrent|warp|whitelist)$"),
	"x-durev-type":  regexp.MustCompile("(?i)^(common|bridge|luxhost|warp_common|ufo|mobile_bs|ycdn_common|fixed|default|white|black|whitelist|blacklist)$"),
	"type":          regexp.MustCompile("(?i)^(tcp|raw|udp|ws|http|httpupgrade|xhttp|grpc|quic|kcp|h2|splithttp|http2)$"),
	"security":      regexp.MustCompile("(?i)^(tls|reality|none|auto)$"),
}
var scalar = regexp.MustCompile("(?i)^(-?[0-9]{1,4}(-[0-9]{1,4})?|true|false|on|off|yes|no)$")

func FilterValues(get func(string) string) map[string]string {
	values := map[string]string{}
	for k, pattern := range publicFilterValues {
		if v := get(k); pattern.MatchString(v) {
			values[k] = v
		}
	}
	for _, k := range providerParameters {
		if v := get(k); scalar.MatchString(v) {
			values[k] = v
		}
	}
	return values
}

func text(m object, k string) string { s, _ := m[k].(string); return s }
func obj(m object, k string) object  { o, _ := m[k].(object); return o }
func compact(v any) string           { b, _ := json.Marshal(v); return string(b) }
func encodeVMess(v object) string {
	return "vmess://" + base64.RawStdEncoding.EncodeToString([]byte(compact(v)))
}
