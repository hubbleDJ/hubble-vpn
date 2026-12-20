// Package xray starts a private, authenticated TCP gateway per candidate.
// Neither the original Xray listeners nor its routing/API are imported.
package xray

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"hvpn/core"
	"hvpn/drivers/proxy"
	"hvpn/internal/engine"
)

const Protocol = "xray"

type Outbounds []json.RawMessage

// Validate accepts the proxy nodes produced by the previous catalog, including
// a linked freedom fragment outbound. Reject external files and interface hooks.
func (out Outbounds) Validate() error {
	if len(out) == 0 || len(out) > 16 {
		return core.ErrConfig
	}
	if _, ok := out.Remote(); ok {
		return nil
	}
	aux := map[string]bool{}
	var mainTag, dependency string
	for i, raw := range out {
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil || !safe(m) {
			return core.ErrConfig
		}
		for k := range m {
			switch k {
			case "tag", "protocol", "settings", "streamSettings", "mux":
			default:
				return core.ErrConfig
			}
		}
		tag, _ := m["tag"].(string)
		settings, ok := m["settings"].(map[string]any)
		if !ok {
			return core.ErrConfig
		}
		if i > 0 {
			if tag == "" || tag == mainTag || aux[tag] || m["protocol"] != "freedom" || len(settings) != 1 || settings["fragment"] == nil || m["streamSettings"] != nil {
				return core.ErrConfig
			}
			aux[tag] = true
			continue
		}
		mainTag = tag
		var field string
		switch m["protocol"] {
		case "vless", "vmess":
			field = "vnext"
		case "trojan", "shadowsocks":
			field = "servers"
		case "hysteria":
			if len(out) != 1 || !validHysteria2(m, settings) {
				return core.ErrConfig
			}
		default:
			return core.ErrConfig
		}
		endpoints, _ := settings[field].([]any)
		if field == "" {
			endpoints = []any{settings}
		}
		// A candidate is one endpoint. Multiple servers inside one outbound
		// would let the engine switch behind the profile selector.
		if len(endpoints) != 1 {
			return core.ErrConfig
		}
		for _, entry := range endpoints {
			ep, _ := entry.(map[string]any)
			host, _ := ep["address"].(string)
			port, _ := ep["port"].(float64)
			if host == "" || strings.ContainsAny(host, " /\\@?#\t\r\n") || port < 1 || port > 65535 || port != float64(int(port)) {
				return core.ErrConfig
			}
			if m["protocol"] == "shadowsocks" {
				method, _ := ep["method"].(string)
				password, _ := ep["password"].(string)
				if len(endpoints) != 1 || !validSS(method, password) {
					return core.ErrConfig
				}
			}
			if field == "vnext" {
				users, _ := ep["users"].([]any)
				if len(users) != 1 {
					return core.ErrConfig
				}
				for _, v := range users {
					u, _ := v.(map[string]any)
					id, _ := u["id"].(string)
					if id == "" {
						return core.ErrConfig
					}
				}
			} else if pass, _ := ep["password"].(string); field == "servers" && pass == "" {
				return core.ErrConfig
			}
		}
		stream, _ := m["streamSettings"].(map[string]any)
		sock, _ := stream["sockopt"].(map[string]any)
		dependency, _ = sock["dialerProxy"].(string)
	}
	if dependency != "" && !aux[dependency] {
		return core.ErrConfig
	}
	return nil
}

func validSS(method, password string) bool {
	size := 32
	switch strings.ToLower(method) {
	case "aes-128-gcm", "aes-256-gcm", "aead_aes_128_gcm", "aead_aes_256_gcm", "chacha20-poly1305", "chacha20-ietf-poly1305", "aead_chacha20_poly1305", "xchacha20-poly1305", "xchacha20-ietf-poly1305", "aead_xchacha20_poly1305":
		return password != ""
	case "2022-blake3-aes-128-gcm":
		size = 16
	case "2022-blake3-aes-256-gcm":
	case "2022-blake3-chacha20-poly1305":
		if strings.Contains(password, ":") {
			return false
		}
	default:
		return false
	}
	if method != strings.ToLower(method) {
		return false
	}
	for _, k := range strings.Split(password, ":") {
		b, err := base64.StdEncoding.Strict().DecodeString(k)
		if err != nil || len(b) != size {
			return false
		}
	}
	return true
}

// Hysteria2 uses the endpoint directly in settings. Limit imported JSON to
// the TLS/QUIC client shape built by the two share-link importers.
func validHysteria2(m, settings map[string]any) bool {
	stream, _ := m["streamSettings"].(map[string]any)
	hy, _ := stream["hysteriaSettings"].(map[string]any)
	auth, ok := hy["auth"].(string)
	if !ok || len(auth) > 4096 || len(hy) != 2 || hy["version"] != float64(2) ||
		len(settings) != 3 || settings["version"] != float64(2) || m["mux"] != nil ||
		stream["network"] != "hysteria" || stream["security"] != "tls" {
		return false
	}
	tls, _ := stream["tlsSettings"].(map[string]any)
	sni, _ := tls["serverName"].(string)
	if sni == "" || strings.ContainsAny(sni, " /\\@?#\t\r\n") {
		return false
	}
	for k, v := range tls {
		switch k {
		case "serverName":
		case "alpn":
			protos, _ := v.([]any)
			if len(protos) != 1 || protos[0] != "h3" {
				return false
			}
		case "pinnedPeerCertSha256":
			pin, _ := v.(string)
			if b, err := hex.DecodeString(strings.ReplaceAll(pin, ":", "")); err != nil || len(b) != 32 {
				return false
			}
		case "allowInsecure":
			if v != false {
				return false
			}
		default:
			return false
		}
	}
	if mask, exists := stream["finalmask"]; exists {
		final, _ := mask.(map[string]any)
		udp, _ := final["udp"].([]any)
		if len(stream) != 5 || len(final) != 1 || len(udp) != 1 {
			return false
		}
		layer, _ := udp[0].(map[string]any)
		cfg, _ := layer["settings"].(map[string]any)
		password, _ := cfg["password"].(string)
		return len(layer) == 2 && layer["type"] == "salamander" && len(cfg) == 1 && password != "" && len(password) <= 4096
	}
	return len(stream) == 4
}

func safe(v any) bool {
	switch m := v.(type) {
	case map[string]any:
		for k, v := range m {
			key := strings.ToLower(k)
			if strings.HasSuffix(key, "file") || strings.HasSuffix(key, "filepath") {
				return false
			}
			switch key {
			case "interface", "mark", "tproxy", "sendthrough", "proxysettings", "certificates", "sockoptproxy", "addressportstrategy", "tcpcongestion":
				return false
			}
			if !safe(v) {
				return false
			}
		}
	case []any:
		for _, entry := range m {
			if !safe(entry) {
				return false
			}
		}
	}
	return true
}

type Driver struct {
	Credentials func(context.Context, core.Target) (string, string, error)
	Uplink      core.Dialer
	RootCAs     *x509.CertPool // nil uses platform trust
	IPMode      string
	Binary      string
	Network     func() (string, []string)
	// CheckAddress is a trusted TLS endpoint (host:port) supplied by the app.
	CheckAddress string
	Lookup       func(core.Target) (Outbounds, error)
}

type session struct {
	*engine.Process
	core.Dialer
	opening time.Duration
}

func (s *session) OpeningLatency() time.Duration { return s.opening }

func configuration(out Outbounds, port uint16, user, password, mode string) ([]byte, error) {
	return configured(out, port, user, password, mode, nil)
}

func configured(out Outbounds, port uint16, user, password, mode string, network func() (string, []string)) ([]byte, error) {
	if err := out.Validate(); err != nil {
		return nil, err
	}
	if mode == "ipv4" || mode == "ipv6" {
		var main map[string]json.RawMessage
		if json.Unmarshal(out[0], &main) != nil {
			return nil, core.ErrConfig
		}
		main["targetStrategy"], _ = json.Marshal("ForceIPv" + mode[3:])
		body, err := json.Marshal(main)
		if err != nil {
			return nil, core.ErrConfig
		}
		out = append(Outbounds{body}, out[1:]...)
	}
	cfg := map[string]any{
		"log": map[string]string{"loglevel": "none"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "socks",
			"settings": map[string]any{"auth": "password", "udp": network != nil, "ip": "127.0.0.1", "accounts": []any{map[string]string{"user": user, "pass": password}}},
		}},
		"outbounds": out,
	}
	if network != nil {
		iface, servers := network()
		if iface == "" || len(servers) == 0 {
			return nil, core.ErrBinding
		}
		// Add trusted host settings only after checking the untrusted source.
		// Bind both the resolver and every transport to the physical NIC.
		var exits []any
		for _, raw := range out {
			var o map[string]any
			if json.Unmarshal(raw, &o) != nil || o["tag"] == "hvpn-physical" {
				return nil, core.ErrConfig
			}
			stream, _ := o["streamSettings"].(map[string]any)
			if stream == nil {
				stream = map[string]any{}
				o["streamSettings"] = stream
			}
			sock, _ := stream["sockopt"].(map[string]any)
			if sock == nil {
				sock = map[string]any{}
				stream["sockopt"] = sock
			}
			sock["interface"] = iface
			sock["domainStrategy"] = "ForceIP"
			exits = append(exits, o)
		}
		exits = append(exits, map[string]any{"tag": "hvpn-physical", "protocol": "freedom", "streamSettings": map[string]any{"sockopt": map[string]any{"interface": iface}}})
		cfg["outbounds"] = exits
		cfg["dns"] = map[string]any{"tag": "hvpn-resolver", "servers": servers}
		cfg["routing"] = map[string]any{"rules": []any{map[string]any{"type": "field", "inboundTag": []string{"hvpn-resolver"}, "outboundTag": "hvpn-physical"}}}
	}
	return json.Marshal(cfg)
}

func (d Driver) Probe(ctx context.Context, t core.Target) (time.Duration, error) {
	// Do not even request credentials during a source-level diagnostic.
	d.Credentials = nil
	s, latency, err := d.start(ctx, t)
	if err != nil {
		return 0, err
	}
	_ = s.Close()
	return latency, nil
}
func (d Driver) Open(ctx context.Context, t core.Target) (core.Session, error) {
	s, _, err := d.start(ctx, t)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (d Driver) start(ctx context.Context, t core.Target) (core.Session, time.Duration, error) {
	host, port, err := net.SplitHostPort(d.CheckAddress)
	n, e := strconv.ParseUint(port, 10, 16)
	if err != nil || e != nil || n == 0 || host == "" || d.Lookup == nil {
		return nil, 0, core.ErrConfig
	}
	out, err := d.Lookup(t)
	if err != nil {
		return nil, 0, core.ErrConfig
	}
	if r, ok := out.Remote(); ok {
		if r.Protocol == "cstp" {
			if d.Credentials == nil {
				return nil, 0, core.ErrUnmeasured
			}
			user, password, err := d.Credentials(ctx, t)
			if err != nil {
				return nil, 0, core.ErrAuth
			}
			s, err := proxy.OpenCSTP(ctx, r, d.Uplink, d.RootCAs, user, password)
			return s, 0, err
		}
		s, err := proxy.NewRemote(r, d.Uplink, d.RootCAs)
		if err != nil {
			return nil, 0, err
		}
		start := time.Now()
		conn, err := s.DialContext(ctx, "tcp", d.CheckAddress)
		if err != nil {
			s.Close()
			return nil, 0, err
		}
		defer conn.Close()
		if tls.Client(conn, &tls.Config{ServerName: host, RootCAs: d.RootCAs, MinVersion: tls.VersionTLS12}).HandshakeContext(ctx) != nil {
			s.Close()
			return nil, 0, core.ErrTLS
		}
		elapsed := time.Since(start)
		return openedRemote{s, elapsed}, elapsed, nil
	}
	// The child cannot inherit a Go listener. Use a fresh loopback port and
	// per-process credentials; never reuse an unauthenticated listener.
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, 0, core.ErrEngine
	}
	endpoint := listener.Addr().(*net.TCPAddr).AddrPort()
	user, password := rand.Text(), rand.Text()
	body, err := configured(out, endpoint.Port(), user, password, d.IPMode, d.Network)
	_ = listener.Close()
	if err == core.ErrBinding {
		return nil, 0, core.ErrBinding
	}
	if err != nil {
		return nil, 0, core.ErrConfig
	}
	proc, err := engine.Start(ctx, d.Binary, "", body, "run", "-config", "stdin:")
	if err != nil {
		return nil, 0, err
	}
	s, elapsed, err := verify(ctx, proc, endpoint, user, password, d.CheckAddress, &tls.Config{ServerName: host, RootCAs: d.RootCAs, MinVersion: tls.VersionTLS12})
	if err != nil {
		_ = proc.Close()
		return nil, 0, err
	}
	return s, elapsed, nil
}

func verify(ctx context.Context, proc *engine.Process, ep netip.AddrPort, user, password, check string, tlsConfig *tls.Config) (*session, time.Duration, error) {
	gateway := ep.String()
	d, err := proxy.AuthenticatedSOCKS(gateway, user, password)
	if err != nil {
		return nil, 0, err
	}
	err = proc.Await(ctx, func() bool {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", gateway)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	})
	if err != nil {
		return nil, 0, err
	}
	// A SOCKS CONNECT response alone is not proof of an upstream connection.
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", check)
	if err != nil {
		return nil, 0, core.ErrOpen
	}
	defer c.Close()
	if err := tls.Client(c, tlsConfig).HandshakeContext(ctx); err != nil {
		return nil, 0, core.ErrTLS
	}
	select {
	case <-proc.Done():
		return nil, 0, core.ErrEngine
	default:
	}
	elapsed := time.Since(start)
	return &session{proc, d, elapsed}, elapsed, nil
}
