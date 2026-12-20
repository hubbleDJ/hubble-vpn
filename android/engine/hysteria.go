package main

import (
	"context"

	"net"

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
