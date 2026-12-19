package openvpn

import (
	"strings"
	"testing"
)

func TestTransportOnly(t *testing.T) {
	b, _, err := Parse([]byte("client\nremote a.invalid\nremote b.invalid 443 tcp-client\nproto udp4\nport 1234\n<ca>\nremote fake.invalid\n</ca>\nauth-user-pass\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]bool{}
	body, e := rewrite(b.Config, func(proto, dest string) (int, error) { calls[proto+":"+dest] = true; return 4444, nil })
	if e != nil || len(calls) != 2 || !calls["udp4:a.invalid:1234"] || !calls["tcp:b.invalid:443"] {
		t.Fatal("transport mapping failure", e)
	}
	_, meta, e := Parse(body, nil)
	if e != nil || !meta.NeedsAuth || !strings.Contains(string(body), "remote fake.invalid") || strings.Count(string(body), "remote 127.0.0.1 4444") != 2 {
		t.Fatal("changed client settings", e)
	}
}
