package desktop

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"hvpn/core"
)

// All fields are protected by board.mu. Only the last address and aggregate
// counters live in memory. A new capture or a disconnect starts a new window.
type exitStats struct {
	link               *capture
	session            uint64
	node               string
	servers, addresses changeStats
	ip                 netip.Addr
	checked, next      time.Time
	cancel             context.CancelFunc
	failed             bool
}

type changeStats struct {
	start, last time.Time
	changes     int
}

func (c *changeStats) observe(at time.Time, changed bool) {
	if c.start.IsZero() {
		c.start = at
		return
	}
	if changed {
		c.changes++
		c.last = at
	}
}

// Include the first observed period, exclude the unfinished one.
func (c changeStats) mean() int64 {
	if c.changes == 0 {
		return 0
	}
	return c.last.Sub(c.start).Milliseconds() / int64(c.changes)
}

func (x *exitStats) resetIP() {
	if x.cancel != nil {
		x.cancel()
	}
	x.ip, x.checked, x.next, x.cancel, x.failed = netip.Addr{}, time.Time{}, time.Time{}, nil, false
	x.addresses = changeStats{}
}

func (x *exitStats) selectNode(st core.Status, now time.Time) {
	if !x.servers.start.IsZero() && x.session == st.SessionID {
		return
	}
	if x.cancel != nil {
		x.cancel()
		x.cancel = nil
	}
	x.servers.observe(now, st.NodeID != x.node)
	x.node, x.session = st.NodeID, st.SessionID
	// Retain the previous value for comparison only, never display it for a new session.
	x.checked, x.next, x.failed = time.Time{}, time.Time{}, false
}

func (x *exitStats) record(ip netip.Addr, now time.Time) {
	x.failed = !ip.IsValid()
	if x.failed {
		return
	}
	x.addresses.observe(now, x.ip != ip)
	x.ip, x.checked = ip, now
}

func (x *exitStats) summary(now time.Time, disabled bool) object {
	v := object{"switches": x.servers.changes, "meanSwitchMs": x.servers.mean()}
	if disabled {
		return v
	}
	if !x.addresses.start.IsZero() {
		v["changes"], v["meanChangeMs"] = x.addresses.changes, x.addresses.mean()
		if !x.checked.IsZero() {
			v["observedMs"] = x.checked.Sub(x.addresses.start).Milliseconds()
		}
	}
	if x.failed || !x.checked.IsZero() && now.Sub(x.checked) > 90*time.Second {
		v["unavailable"] = true
	} else if !x.checked.IsZero() {
		v["ip"], v["checkedAt"] = x.ip.String(), x.checked.UnixMilli()
	}
	return v
}

func (b *board) forgetExit(id string) {
	if x := b.exits[id]; x != nil {
		x.resetIP()
		delete(b.exits, id)
	}
}

func (b *board) monitorExit(k *core.Core, link *capture, mode, id string, st core.Status, now time.Time) {
	x := b.exits[id]
	if x == nil || x.link != link {
		b.forgetExit(id)
		x = &exitStats{link: link}
		b.exits[id] = x
	}
	x.selectNode(st, now)
	if b.pub.prefs.Settings.DisableIPCheck || x.cancel != nil || now.Before(x.next) {
		return
	}
	ctx, cancel := context.WithTimeout(b.ctx, 8*time.Second)
	x.cancel, x.next = cancel, now.Add(time.Minute)
	go func() {
		defer cancel()
		ip := checkExitIP(ctx, mode, func(ctx context.Context, network, addr string) (net.Conn, error) {
			return k.DialProfile(ctx, id, st.SessionID, network, addr)
		})
		b.mu.Lock()
		defer b.mu.Unlock()
		if ctx.Err() == context.Canceled || b.ctx.Err() != nil || b.exits[id] != x || x.session != st.SessionID {
			return
		}
		x.cancel = nil
		b.a.mu.Lock()
		same := b.a.tun == link && b.a.kernel == k
		b.a.mu.Unlock()
		live, _ := k.Status(id)
		if same && live.SessionID == st.SessionID && !b.pub.prefs.Settings.DisableIPCheck {
			x.record(ip, time.Now())
		}
	}()
}

// Keep the address family stable to avoid counting IPv4/IPv6 alternation.
func checkExitIP(ctx context.Context, mode string, dial dialFunc) netip.Addr {
	url := "https://api.ipify.org/"
	if mode == "ipv6" {
		url = "https://api6.ipify.org/"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return netip.Addr{}
	}
	client := &http.Client{Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return netip.Addr{}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return netip.Addr{}
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 65))
	if err != nil || len(body) > 64 {
		return netip.Addr{}
	}
	return parseExitIP(string(body), mode == "ipv6")
}

func parseExitIP(body string, ipv6 bool) netip.Addr {
	ip, err := netip.ParseAddr(strings.TrimSpace(body))
	if err != nil || ip.Is6() != ipv6 || ip.Is4In6() || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return netip.Addr{}
	}
	return ip
}
