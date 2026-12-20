package main

import (
	"hvpn/internal/links"
	"strings"
)

var filterValues = links.FilterValues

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
