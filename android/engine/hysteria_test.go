package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	xcore "github.com/xtls/xray-core/core"
	"hvpn/core"
	"hvpn/drivers/xray"
)

func TestHysteria2Import(t *testing.T) {
	auth, mask := rand.Text(), rand.Text()
	link := "hy2://" + auth + "%3Apass@example.org/?obfs=salamander&obfs-password=" + mask + "&sni=example.org#Test%20Node"
	nodes, err := parse(link + "\n" + strings.Replace(link, "hy2://", "hysteria2://", 1))
	if err != nil || len(nodes) != 1 || nodes[0].Name != "Test Node" || nodes[0].Protocol != "Hysteria2" {
		t.Fatal("Hysteria2 import")
	}
	var out object
	if json.Unmarshal(nodes[0].outbound, &out) != nil || obj(out, "settings")["port"] != float64(443) ||
		text(obj(obj(out, "streamSettings"), "hysteriaSettings"), "auth") != auth+":pass" {
		t.Fatal("wrong endpoint")
	}
	public, _ := json.Marshal(nodes)
	if strings.Contains(string(public), auth) || strings.Contains(string(public), mask) {
		t.Fatal("credentials in summary")
	}
	for _, bad := range []string{"insecure=1", "obfs=unknown", "obfs=salamander", "pinSHA256=bad", "sni=a&sni=b", "unexpected=yes"} {
		if _, err := parse("hy2://" + auth + "@example.org?" + bad); err == nil {
			t.Error("accepted unsupported settings")
		}
	}
	again, err := parse(string(nodes[0].outbound))
	if err != nil || len(again) != 1 || nodes[0].ID != again[0].ID || again[0].Protocol != "Hysteria2" {
		t.Fatal("archive round trip")
	}
}

// A private loopback QUIC listener checks both embedded Android Xray and,
// when provided, the packaged desktop executable against the same endpoint.
func TestHysteria2Session(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "confirmed") }))
	defer target.Close()
	pool := x509.NewCertPool()
	pool.AddCert(target.Certificate())
	cert := target.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal("test key")
	}
	lines := func(kind string, b []byte) []string {
		return strings.Split(string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b})), "\n")
	}
	for _, obfs := range []bool{false, true} {
		t.Run(fmt.Sprintf("mask-%t", obfs), func(t *testing.T) {
			udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := udp.LocalAddr().(*net.UDPAddr).Port
			udp.Close()
			auth, mask := rand.Text(), rand.Text()
			stream := object{"network": "hysteria", "security": "tls", "hysteriaSettings": object{"version": 2, "auth": auth},
				"tlsSettings": object{"alpn": []string{"h3"}, "certificates": []object{{"certificate": lines("CERTIFICATE", cert.Certificate[0]), "key": lines("PRIVATE KEY", key)}}}}
			link := fmt.Sprintf("hysteria2://%s@127.0.0.1:%d/?sni=example.com&pinSHA256=%x", auth, port, sha256.Sum256(cert.Certificate[0]))
			if obfs {
				stream["finalmask"] = object{"udp": []object{{"type": "salamander", "settings": object{"password": mask}}}}
				link += "&obfs=salamander&obfs-password=" + mask
			}
			body, _ := json.Marshal(object{"log": object{"loglevel": "none"}, "inbounds": []object{{
				"listen": "127.0.0.1", "port": port, "protocol": "hysteria", "settings": object{"version": 2, "clients": []object{{"auth": auth}}}, "streamSettings": stream,
			}}, "outbounds": []object{{"protocol": "freedom", "settings": object{}}}})
			server, err := xcore.StartInstance("json", body)
			if err != nil {
				t.Fatal("failed to start test listener")
			}
			defer server.Close()
			entries, err := parse(link)
			if err != nil || len(entries) != 1 {
				t.Fatal("could not import test URI")
			}
			node := entries[0]
			check := target.Listener.Addr().String()
			d := driver{nodes: map[string]descriptor{node.ID: node}, check: check, tlsConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}}
			test := func(t *testing.T, open func(context.Context, core.Target) (core.Session, error)) {
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel()
				session, err := open(ctx, core.Target{Node: core.Node{ID: node.ID, Protocol: node.Protocol}})
				if err != nil {
					t.Fatalf("probe failed: %v", err)
				}
				defer session.Close()
				transport := &http.Transport{DialContext: session.DialContext, TLSClientConfig: d.tlsConfig, DisableKeepAlives: true}
				resp, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get(target.URL)
				if err != nil {
					t.Fatal("HTTPS failed")
				}
				defer resp.Body.Close()
				got, err := io.ReadAll(resp.Body)
				if err != nil || string(got) != "confirmed" {
					t.Fatal("bad response")
				}
			}
			t.Run("embedded", func(t *testing.T) { test(t, d.Open) })
			t.Run("independent-account", func(t *testing.T) {
				// A second source at the same address must perform its own handshake.
				second, err := parse(strings.Replace(link, auth, rand.Text(), 1))
				if err != nil {
					t.Fatal("second source")
				}
				other := second[0]
				separate := driver{nodes: map[string]descriptor{other.ID: other}, check: check, tlsConfig: d.tlsConfig}
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if s, e := separate.Open(ctx, core.Target{Node: core.Node{ID: other.ID, Protocol: other.Protocol}}); e == nil {
					s.Close()
					t.Fatal("shared an authenticated session between different sources")
				}
			})
			if binary := os.Getenv("HVPN_TEST_XRAY"); binary != "" {
				desktop := xray.Driver{Binary: binary, RootCAs: pool, CheckAddress: check, Lookup: func(core.Target) (xray.Outbounds, error) { return node.outbounds(), nil }}
				t.Run("desktop", func(t *testing.T) { test(t, desktop.Open) })
			}
		})
	}
}
