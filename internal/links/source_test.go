package links

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hvpn/core"
	"strings"
	"testing"
)

func TestMixed(t *testing.T) {
	id := fmt.Sprintf("%x", randomID())
	lines := []string{"vless://" + id + "@example.com:443", "trojan://" + rand.Text() + "@example.com:443", "tuic://" + id + ":" + rand.Text() + "@example.com:443", "unknown://" + rand.Text()}
	nodes, r, err := Parse(strings.Join(lines, "\n"))
	if err != nil || len(nodes) != 3 || len(r.Skipped) != 1 || nodes[2].Family != "tuic5" || nodes[0].Family != "vless" || nodes[1].Family != "trojan" {
		t.Fatal(r)
	}
	for _, n := range nodes {
		again, _, err := Parse(string(n.Outbound))
		if err != nil || again[0].ID != n.ID {
			t.Fatal("round trip", n.Family)
		}
	}
	var batch []string
	for i := 0; i < 98; i++ {
		batch = append(batch, fmt.Sprintf("trojan://%s@example.com:443#item%d", rand.Text(), i))
	}
	batch = append(batch, "unknown://"+rand.Text(), "tuic://"+rand.Text()+"@example.com:443")
	nodes, r, err = Parse(base64.RawURLEncoding.EncodeToString([]byte(strings.Join(batch, "\n"))))
	if err != nil || r.Total != 100 || len(nodes) != 98 || len(r.Skipped) != 2 {
		t.Fatal("mixed batch", err)
	}
	batch[1], batch[0] = batch[0], batch[1]
	swapped, _, err := Parse(strings.ReplaceAll(strings.Join(batch, "\n"), "item", "renamed"))
	if err != nil || swapped[0].ID != nodes[1].ID {
		t.Fatal("unstable IDs")
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), "://") {
		t.Fatal("unsafe report")
	}
}
func randomID() []byte { v := make([]byte, 16); rand.Read(v); return v }
func TestProviderContainers(t *testing.T) {
	for _, raw := range []string{
		"proxies:\n  - name: A\n    type: trojan\n    server: example.com\n    port: 443\n    password: " + rand.Text() + "\n    tls: true",
		`{"outbounds":[{"type":"trojan","server":"example.com","server_port":443,"password":"` + rand.Text() + `","tls":{"enabled":true}}]}`,
	} {
		n, _, e := Parse(raw)
		if e != nil || len(n) != 1 || n[0].Family != "trojan" {
			t.Fatal("conversion")
		}
	}
	for _, raw := range []string{"<html>no</html>", "socks5://127.0.0.1:9000", "http://[::1]:8000", "https://localhost:8000", "anytls://" + rand.Text() + "@example.com:8443?insecure=1", "tuic://" + rand.Text() + "@example.com:443", "proxies: &a [*a]"} {
		if _, _, e := Parse(raw); e == nil {
			t.Fatal("unsafe input")
		}
	}
}

func TestLegacyExplicitOnly(t *testing.T) {
	secret := rand.Text()
	list := "tuic://" + secret + "@example.org:443?version=4\nhysteria://example.org:443?auth=" + secret + "&upmbps=10&downmbps=20"
	nodes, _, err := Parse(list)
	if err != nil || len(nodes) != 2 || nodes[0].Family != "tuic4" || nodes[1].Family != "hy1" {
		t.Fatal("version mismatch")
	}
	for _, node := range nodes {
		if _, ok := core.ProtocolGroup("auto", node.Family); ok {
			t.Fatal("legacy auto")
		}
		if _, ok := core.ProtocolGroup("only:"+node.Family, node.Family); !ok {
			t.Fatal("explicit selection")
		}
		again, _, err := Parse(string(node.Outbound))
		if err != nil || again[0].ID != node.ID {
			t.Fatal("archive")
		}
	}
}

func TestSeparateGateway(t *testing.T) {
	const gw = "anyconnect://gateway.example.org"
	n, _, err := Parse(gw)
	if err != nil || len(n) != 1 || n[0].Family != "cstp" {
		t.Fatal("CSTP import")
	}
	n, r, err := Parse(gw + "\ntrojan://" + rand.Text() + "@edge.example.org:443")
	if err != nil || len(n) != 1 || len(r.Skipped) != 1 || r.Skipped[0].Index != 1 || n[0].Family != "trojan" {
		t.Fatal("CSTP mixed")
	}
	if _, _, err = Parse("anyconnect://" + rand.Text() + "@gateway.example.org"); err == nil {
		t.Fatal("credentials in gateway")
	}
}

func TestShadowsocksMethods(t *testing.T) {
	for method, size := range map[string]int{"aes-128-gcm": 16, "aes-256-gcm": 32, "chacha20-ietf-poly1305": 32, "2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32, "2022-blake3-chacha20-poly1305": 32} {
		secret := make([]byte, size)
		rand.Read(secret)
		uri := func(key []byte) string {
			return "ss://" + base64.RawURLEncoding.EncodeToString([]byte(method+":"+base64.StdEncoding.EncodeToString(key))) + "@edge.example.org:443"
		}
		family := "shadowsocks"
		if strings.HasPrefix(method, "2022-") {
			family = "ss2022"
			if _, _, err := Parse(uri(secret[1:])); err == nil {
				t.Fatal("invalid key length", method)
			}
		}
		n, _, err := Parse(uri(secret))
		if err != nil || len(n) != 1 || n[0].Family != family {
			t.Fatal(method, "import")
		}
	}
}

func TestShareNameRedactsPrivateOptions(t *testing.T) {
	id := fmt.Sprintf("%x", randomID())
	opaque := rand.Text()
	base := "vless://" + id + "@example.com:443?security=tls&type=ws&"
	for _, tc := range []struct{ query, label, want string }{
		{"x-durev-prio=2", "Auto 2", "Auto 2"},
		{"x-durev-prio=" + opaque, "Auto " + opaque, "Auto <redacted>"},
		{"concurrency=8&host=8", "Auto 8", "Auto <redacted>"},
		{"x-durev-prio=3&host=3", "Auto 3", "Auto <redacted>"},
		{"concurrency=4", "Auto " + id, "Auto <redacted>"},
	} {
		nodes, _, err := Parse(base + tc.query + "#" + tc.label)
		if err != nil || len(nodes) != 1 || nodes[0].Name != tc.want {
			t.Fatal("unexpected display name or import failure")
		}
		if strings.Contains(tc.query, opaque) {
			if value, ok := nodes[0].Parameters["x-durev-prio"]; !ok || value != "" {
				t.Fatal("missing or unmasked private parameter")
			}
		}
	}
}
