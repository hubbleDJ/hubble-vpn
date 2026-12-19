// Package release exposes the existing verification key to both Go engines.
package release

import (
	_ "embed"
	"encoding/base64"
	"strings"
)

//go:embed channel.properties
var properties string

func PublicKey() []byte {
	for _, line := range strings.Split(properties, "\n") {
		if s, ok := strings.CutPrefix(line, "publicKey="); ok {
			v, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
			return v
		}
	}
	return nil
}
