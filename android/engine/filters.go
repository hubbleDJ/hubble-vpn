package main

import (
	"regexp"
	"strings"
)

// Never expose arbitrary URI parameters (including credentials and paths).
var publicFilterValues = map[string]*regexp.Regexp{
	"x-durev-block": regexp.MustCompile("(?i)^(autoloca|bridge|regular|russian|torrent|warp|whitelist)$"),
	"x-durev-type":  regexp.MustCompile("(?i)^(common|bridge|luxhost|warp_common|ufo|mobile_bs|ycdn_common|fixed|default|white|black|whitelist|blacklist)$"),
	"type":          regexp.MustCompile("(?i)^(tcp|raw|udp|ws|http|httpupgrade|xhttp|grpc|quic|kcp|h2|splithttp|http2)$"),
	"security":      regexp.MustCompile("(?i)^(tls|reality|none|auto)$"),
}
var scalar = regexp.MustCompile("(?i)^(-?[0-9]{1,4}(-[0-9]{1,4})?|true|false|on|off|yes|no)$")

func filterValues(get func(string) string) map[string]string {
	values := map[string]string{}
	for k, pattern := range publicFilterValues {
		if v := get(k); pattern.MatchString(v) {
			values[k] = v
		}
	}
	for _, k := range []string{"x-durev-prio", "x-durev-sni-change", "x-durev-fixed", "concurrency", "x-durev-block", "x-durev-type"} {
		if v := get(k); scalar.MatchString(v) {
			values[k] = v
		}
	}
	return values
}

func validFilters(c object) bool {
	if c["filters"] == nil {
		return true
	}
	items, ok := c["filters"].([]any)
	if !ok || len(items) > 16 {
		return false
	}
	for _, item := range items {
		rule, _ := item.(object)
		_, ok := rule["exclude"].(bool)
		v := strings.TrimSpace(text(rule, "value"))
		if !ok || v == "" || len([]rune(v)) > 120 || strings.IndexFunc(v, func(r rune) bool { return r < 32 }) >= 0 {
			return false
		}
		switch text(rule, "field") {
		case "name", "type", "security", "x-durev-prio", "x-durev-sni-change", "x-durev-fixed", "concurrency", "x-durev-block", "x-durev-type":
		default:
			return false
		}
	}
	return true
}
