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
	away, home := Legacy("away|"+identity), Legacy("home|"+identity)
	if !ValidFilters(away) || len(home) != 1 {
		t.Fatal("migration")
	}
	n := home[0].Network
	if Allows(away, n) || !Allows(home, n) {
		t.Fatal("router mismatch")
	}
	for _, other := range []Network{{}, {Gateway: n.Gateway, Subnet: n.Subnet, Certificate: strings.Repeat("b", 64)}, {Certificate: n.Certificate}} {
		if Allows(home, other) || !Allows(away, other) || !Allows(nil, other) {
			t.Fatal("unknown")
		}
	}
	for _, invalid := range []string{"1.1.1.1|1.1.1.0/24", "127.0.0.1|127.0.0.0/8", "10.0.0.1|10.2.0.0/24", "host.invalid|host", ""} {
		if Identify(t.Context(), invalid, nil) != "" || Valid("home|"+invalid+"|"+strings.Repeat("a", 64)) {
			t.Fatal(invalid)
		}
	}
}

func TestNetworkFilters(t *testing.T) {
	n := Network{Name: "A", SSID: "Office", MAC: "02:11:22:33:44:55"}
	b := Network{Name: "B", SSID: "B"}
	filters := []Filter{{Network: b}, {Network: n}}
	if !ValidFilters(filters) || !Allows(filters, n) || !Allows(filters, b) || Allows(filters, Network{SSID: n.SSID}) {
		t.Fatal("match")
	}
	deny := Filter{Network: Network{Name: "Except", SSID: n.SSID}, Exclude: true}
	if Allows(append(filters, deny), n) || Allows(append([]Filter{deny}, filters...), n) || !Allows([]Filter{deny}, b) {
		t.Fatal("deny")
	}
	for _, bad := range []Network{{Name: "empty"}, {Name: "mac", MAC: "invalid"}, {Name: "ip", Gateway: "192.168.10.1"}, {Name: "cert", Certificate: "a"}} {
		if ValidFilters([]Filter{{Network: bad}}) {
			t.Fatal("validation")
		}
	}
}
