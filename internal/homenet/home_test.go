package homenet

import (
	"context"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHomePin(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	link := Link("192.168.11.1", "192.168.11.8/24")
	if link != "192.168.11.1|192.168.11.0/24" {
		t.Fatal(link)
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "192.168.11.1:443" {
			t.Fatal(addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	identity := Identify(t.Context(), link, dial)
	away, home := "away|"+identity, "home|"+identity
	if !Valid(away) || !Valid(home) || Allows(away, identity) || !Allows(home, identity) {
		t.Fatal("router mismatch")
	}
	for _, other := range []string{"", link + "|" + strings.Repeat("b", 64), strings.ReplaceAll(identity, "11.", "12.")} {
		if Allows(home, other) || !Allows(away, other) || !Allows("", other) {
			t.Fatal("unrecognized network granted home exemption")
		}
	}
	for _, invalid := range []string{"1.1.1.1|1.1.1.0/24", "127.0.0.1|127.0.0.0/8", "10.0.0.1|10.2.0.0/24", "host.invalid|host", ""} {
		if Identify(t.Context(), invalid, nil) != "" || Valid("home|"+invalid+"|"+strings.Repeat("a", 64)) {
			t.Fatal(invalid)
		}
	}
}
