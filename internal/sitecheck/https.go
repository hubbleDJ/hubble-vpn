package sitecheck

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"hvpn/core"
)

// HTTPS checks only the root of the user-supplied host. Do not send the
// pasted path, query, credentials or cookies. A change of profile during
// the request must not leak the probe to a different exit.
func HTTPS(ctx context.Context, c *core.Core, host string, route core.Route) string {
	if route.Action == core.Block {
		return "HTTPS-запрос заблокирован"
	}
	current, err := c.Route(host)
	if err != nil || current != route {
		return "Маршрут изменился, повтори проверку"
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	target := (&url.URL{Scheme: "https", Host: host, Path: "/"}).String()
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		name, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, core.ErrDestination
		}
		if next, err := c.Route(name); err != nil || next != route {
			return nil, core.ErrLost
		}
		return c.DialProfile(ctx, route.ProfileID, route.SessionID, network, addr)
	}
	report := Probe(ctx, Spec{URL: target}, dial, Options{})
	if report.State == Pass {
		return fmt.Sprintf("HTTPS %d · %d мс", report.Status, report.MS)
	}
	if report.Status != 0 {
		return fmt.Sprintf("HTTPS %d · %s", report.Status, report.Summary())
	}
	return "HTTPS · " + report.Summary()
}
