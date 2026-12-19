package main

import (
	"context"
	"encoding/hex"
	"net"
	"net/url"
	"strconv"
	"strings"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"hvpn/core"
)

// The embedded Xray Hysteria pool is process-wide and keyed by destination
// alone. Use a per-node destination inside the pool and restore the actual
// host only on this session's UDP dial. TLS still uses the original SNI.
type hyEndpointKey struct{}
type hyEndpoint struct{ alias, host string }
type hyDialer struct{ internet.DefaultSystemDialer }

const hySuffix = ".hy2.hvpn.invalid"

func init() {
	internet.UseAlternativeSystemDialer(&hyDialer{})
}

func (d *hyDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, opt *internet.SocketConfig) (net.Conn, error) {
	if dest.Address.Family().IsDomain() && strings.HasSuffix(dest.Address.Domain(), hySuffix) {
		ep, ok := ctx.Value(hyEndpointKey{}).(hyEndpoint)
		if !ok || ep.alias != dest.Address.Domain() || dest.Network != xnet.Network_UDP {
			return nil, core.ErrConfig
		}
		dest.Address = xnet.ParseAddress(ep.host)
	}
	return d.DefaultSystemDialer.Dial(ctx, src, dest, opt)
}

// Import only options that can be honoured by the bundled Xray transport.
func hysteria2Link(u *url.URL) (descriptor, error) {
	var empty descriptor
	q, err := url.ParseQuery(u.RawQuery)
	host := u.Hostname()
	if err != nil || host == "" || strings.HasSuffix(u.Host, ":") || (u.Path != "" && u.Path != "/") {
		return empty, unsafeConfig
	}
	for key, values := range q {
		if len(values) != 1 {
			return empty, unsafeConfig
		}
		switch key {
		case "sni", "obfs", "obfs-password", "pinSHA256":
		case "alpn":
			if values[0] != "h3" {
				return empty, unsafeConfig
			}
		case "insecure", "allowInsecure":
			if values[0] != "0" && !strings.EqualFold(values[0], "false") {
				return empty, unsafeConfig
			}
		default:
			return empty, unsafeConfig
		}
	}
	port := 443
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return empty, unsafeConfig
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
		return empty, unsafeConfig
	}
	tls := object{"serverName": sni, "alpn": []string{"h3"}}
	if q.Has("pinSHA256") {
		pin := strings.ReplaceAll(q.Get("pinSHA256"), ":", "")
		if b, err := hex.DecodeString(pin); err != nil || len(b) != 32 {
			return empty, unsafeConfig
		}
		tls["pinnedPeerCertSha256"] = strings.ToLower(pin)
	}
	stream := object{"network": "hysteria", "security": "tls", "tlsSettings": tls,
		"hysteriaSettings": object{"version": 2, "auth": auth}}
	obfs := q.Get("obfs-password")
	if q.Has("obfs") || q.Has("obfs-password") {
		if q.Get("obfs") != "salamander" || obfs == "" {
			return empty, unsafeConfig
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
	return descriptor{Name: name, Protocol: "Hysteria2", outbound: []byte(compact(cfg))}, nil
}
