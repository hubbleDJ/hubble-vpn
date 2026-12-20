package main

import (
	"encoding/json"
	"hvpn/internal/links"
)

var fragmentOptions = links.FragmentOptions

func (n descriptor) outbounds() []json.RawMessage {
	return append([]json.RawMessage{n.outbound}, n.extra...)
}
func (n descriptor) storedOutbound() json.RawMessage {
	if len(n.extra) == 0 {
		return n.outbound
	}
	return json.RawMessage(compact(object{"outbounds": n.outbounds()}))
}
