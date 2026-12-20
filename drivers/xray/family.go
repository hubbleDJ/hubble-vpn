package xray

import (
	"encoding/json"
	"hvpn/core"
	"hvpn/drivers/proxy"
	"strings"
	"time"
)

// Only the first validated outbound selects the transport.
func (out Outbounds) Family() string {
	if len(out) == 0 {
		return ""
	}
	var h struct {
		Protocol string
		Settings struct {
			Version int
			Servers []struct{ Method string }
		}
	}
	if json.Unmarshal(out[0], &h) != nil {
		return ""
	}
	switch h.Protocol {
	case "hysteria":
		if h.Settings.Version == 2 {
			return "hy2"
		}
		return ""
	case "shadowsocks":
		if len(h.Settings.Servers) > 0 && strings.HasPrefix(h.Settings.Servers[0].Method, "2022-") {
			return "ss2022"
		}
	}
	return h.Protocol
}
func (out Outbounds) Transport() string {
	if len(out) == 0 {
		return ""
	}
	var h struct{ StreamSettings struct{ Network string } }
	_ = json.Unmarshal(out[0], &h)
	if h.StreamSettings.Network != "" {
		return h.StreamSettings.Network
	}
	switch out.Family() {
	case "tuic4", "tuic5", "hy1", "hy2":
		return "quic"
	case "naive", "trusttunnel":
		return "h2"
	case "https", "anytls", "cstp":
		return "tls"
	}
	return "tcp"
}
func (out Outbounds) Remote() (proxy.Remote, bool) {
	if len(out) != 1 {
		return proxy.Remote{}, false
	}
	return proxy.Decode(out[0])
}

type openedRemote struct {
	core.Session
	duration time.Duration
}

func (r openedRemote) OpeningLatency() time.Duration { return r.duration }
