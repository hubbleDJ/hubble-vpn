package links

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"testing"
)

func TestWireGuardLink(t *testing.T) {
	seed := func() string { b := make([]byte, 32); rand.Read(b); return base64.StdEncoding.EncodeToString(b) }
	cfg := "[Interface]\nPrivateKey = " + seed() + "\nAddress = 10.20.30.2/32\nDNS = 10.20.30.1\n[Peer]\nPublicKey = " + seed() + "\nEndpoint = example.org:1234\nAllowedIPs = 0.0.0.0/0"
	last := compact(object{"config": cfg})
	item := object{"container": "amnezia-wireguard", "wireguard": object{"last_config": last}}
	for _, raw := range []string{cfg, compact(object{"containers": []object{item}})} {
		for _, packed := range []bool{false, true} {
			body := []byte(raw)
			if packed {
				var b bytes.Buffer
				binary.Write(&b, binary.BigEndian, uint32(len(body)))
				z := zlib.NewWriter(&b)
				z.Write(body)
				z.Close()
				body = b.Bytes()
			}
			link := "vpn://" + base64.RawURLEncoding.EncodeToString(body)
			got, err := WireGuardLink(link)
			if err != nil || got != cfg {
				t.Fatal("lost private configuration")
			}
			if packed {
				body[3] ^= 1
				if _, err := WireGuardLink("vpn://" + base64.RawURLEncoding.EncodeToString(body)); err == nil {
					t.Fatal("wrong length")
				}
			}
		}
	}
	for _, bad := range []string{compact(object{"containers": []object{item, item}}), cfg + "\n[Peer]", compact(object{"containers": []object{{"container": "amnezia-awg", "awg": object{"last_config": last}}}})} {
		if _, err := WireGuardLink("vpn://" + base64.RawURLEncoding.EncodeToString([]byte(bad))); err == nil {
			t.Fatal("ambiguous or unsupported envelope")
		}
	}
}
