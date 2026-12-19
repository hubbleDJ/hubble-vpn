//go:build !darwin

package openvpn

import "hvpn/core"

// Other platforms must provide an explicit, tunnel-bound implementation.
func SystemLink(Interface) (Link, error) { return nil, core.ErrBinding }
