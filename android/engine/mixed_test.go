package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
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
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	_ "github.com/xtls/xray-core/proxy/vmess/inbound"
	"hvpn/core"
	"hvpn/drivers/xray"
	"hvpn/internal/links"
)

// Both inbound servers redirect to independent TLS receivers. Checking the
// payload (not just a selected ID) also catches an accidental direct retry.
func TestMixedExits(t *testing.T) {
	for _, desktop := range []bool{false, true} {
		binary := os.Getenv("HVPN_TEST_XRAY")
		if desktop && binary == "" {
			continue
		}
		t.Run(map[bool]string{false: "embedded", true: "desktop"}[desktop], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
			defer cancel()
			receiver := func(label string) *httptest.Server {
				s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, label) }))
				t.Cleanup(s.Close)
				return s
			}
			first, second, check := receiver("first"), receiver("second"), receiver("direct")
			pool := x509.NewCertPool()
			pool.AddCert(check.Certificate())
			id := make([]byte, 16)
			rand.Read(id)
			id[6] = id[6]&15 | 64
			id[8] = id[8]&63 | 128
			uuid := fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
			auth := rand.Text()
			peer := func(proto string, dest *httptest.Server) (int, *xcore.Instance) {
				l, e := net.Listen("tcp4", "127.0.0.1:0")
				if e != nil {
					t.Fatal("loopback")
				}
				port := l.Addr().(*net.TCPAddr).Port
				l.Close()
				inbound := object{"listen": "127.0.0.1", "port": port, "protocol": proto, "settings": object{"clients": []object{{"id": uuid}}, "decryption": "none"}}
				if proto == "trojan" {
					cert := dest.TLS.Certificates[0]
					key, _ := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
					lines := func(kind string, b []byte) []string {
						return strings.Split(string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b})), "\n")
					}
					inbound["settings"] = object{"clients": []object{{"password": auth}}}
					inbound["streamSettings"] = object{"security": "tls", "tlsSettings": object{"certificates": []object{{"certificate": lines("CERTIFICATE", cert.Certificate[0]), "key": lines("PRIVATE KEY", key)}}}}
				}
				config, _ := json.Marshal(object{"log": object{"loglevel": "none"}, "inbounds": []object{inbound}, "outbounds": []object{{"protocol": "freedom", "settings": object{"redirect": dest.Listener.Addr().String()}}}})
				s, e := xcore.StartInstance("json", config)
				if e != nil {
					t.Fatal("inbound", proto)
				}
				return port, s
			}
			pv, v := peer("vless", second)
			defer v.Close()
			pt, tr := peer("trojan", first)
			defer func() {
				if tr != nil {
					tr.Close()
				}
			}()
			var report links.Report
			ns, e := parseReport(fmt.Sprintf("vless://%s@127.0.0.1:%d\ntrojan://%s@127.0.0.1:%d?security=tls&sni=example.com\ntuic://%s:%s@example.com:443\nunknown://", uuid, pv, auth, pt, uuid, rand.Text()), &report)
			if e != nil || len(ns) != 3 || len(report.Skipped) != 1 {
				t.Fatal("mixed source", report)
			}
			// The fixture uses a per-run pin in place of a public CA.
			var o object
			json.Unmarshal(ns[1].outbound, &o)
			o["streamSettings"].(object)["tlsSettings"].(object)["pinnedPeerCertSha256"] = fmt.Sprintf("%x", sha256.Sum256(first.Certificate().Raw))
			ns[1].outbound, _ = json.Marshal(o)
			d := &driver{nodes: map[string]descriptor{}, check: check.Listener.Addr().String(), tlsConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}}
			a := core.Profile{ID: "video", ProtocolPolicy: "priority:trojan;vless"}
			for _, n := range ns {
				d.nodes[n.ID] = n
				a.Nodes = append(a.Nodes, core.Node{ID: n.ID, Family: n.Family, Protocol: "xray"})
			}
			b := a
			b.ID = "chat"
			b.ProtocolPolicy = "only:vless"
			var out core.Driver = d
			if desktop {
				out = xray.Driver{Binary: binary, RootCAs: pool, CheckAddress: d.check, Lookup: func(t core.Target) (xray.Outbounds, error) { return d.nodes[t.Node.ID].outbounds(), nil }}
			}
			c, e := core.New(core.Config{Profiles: []core.Profile{a, b}, MaxLatency: 3 * time.Second}, map[string]core.Driver{"xray": out}, &net.Dialer{})
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			for _, p := range []core.Profile{a, b} {
				if e := c.Select(ctx, p.ID, core.Selection{FirstReady: true}); e != nil {
					t.Fatal(p.ID, e)
				}
			}
			verify := func(p, want string) uint64 {
				st, _ := c.Status(p)
				transport := &http.Transport{TLSClientConfig: d.tlsConfig, DisableKeepAlives: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return c.DialProfile(ctx, p, st.SessionID, network, addr)
				}}
				resp, e := (&http.Client{Transport: transport, Timeout: 4 * time.Second}).Get(check.URL)
				if e != nil {
					t.Fatal("request failed", p)
				}
				defer resp.Body.Close()
				data, _ := io.ReadAll(resp.Body)
				if string(data) != want {
					t.Fatalf("%s unexpected receiver, want %s", p, want)
				}
				return st.SessionID
			}
			active, stable := verify(a.ID, "first"), verify(b.ID, "second")
			tr.Close()
			tr = nil
			if e := c.Failover(ctx, a.ID, active, core.CandidateChecks{Verify: func(ctx context.Context, _ core.Node, candidate core.Dialer) bool {
				client := http.Client{Transport: &http.Transport{DialContext: candidate.DialContext, TLSClientConfig: d.tlsConfig, DisableKeepAlives: true}, Timeout: 3 * time.Second}
				req, _ := http.NewRequestWithContext(ctx, "GET", check.URL, nil)
				resp, err := client.Do(req)
				if err != nil {
					return false
				}
				defer resp.Body.Close()
				data, _ := io.ReadAll(resp.Body)
				return string(data) == "second"
			}}); e != nil {
				t.Fatal(e)
			}
			verify(a.ID, "second")
			if stable != verify(b.ID, "second") {
				t.Fatal("changed unrelated output")
			}
		})
	}
}

// Exercise actual inbound and outbound implementations. Connecting directly to
// the probe would return the wrong response even if TLS happened to succeed.
func TestXrayMethods(t *testing.T) {
	for _, method := range []string{"vmess", "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"} {
		t.Run(method, func(t *testing.T) {
			recv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "via") }))
			defer recv.Close()
			check := httptest.NewTLSServer(http.NotFoundHandler())
			defer check.Close()
			pool := x509.NewCertPool()
			pool.AddCert(check.Certificate())
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal("listen")
			}
			port := l.Addr().(*net.TCPAddr).Port
			addr := l.Addr().String()
			l.Close()
			b := make([]byte, 32)
			rand.Read(b)
			if strings.Contains(method, "128") {
				b = b[:16]
			}
			password := base64.StdEncoding.EncodeToString(b)
			uri := "ss://" + base64.RawURLEncoding.EncodeToString([]byte(method+":"+password)) + "@" + addr
			protocol := "shadowsocks"
			settings := object{"network": "tcp", "method": method, "password": password}
			if method == "vmess" {
				protocol = "vmess"
				b[6] = b[6]&15 | 64
				b[8] = b[8]&63 | 128
				id := fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
				settings = object{"clients": []object{{"id": id}}}
				raw, _ := json.Marshal(object{"v": "2", "add": "127.0.0.1", "port": port, "id": id, "net": "tcp", "scy": "auto"})
				uri = "vmess://" + base64.StdEncoding.EncodeToString(raw)
			}
			config, _ := json.Marshal(object{"log": object{"loglevel": "none"}, "inbounds": []object{{"listen": "127.0.0.1", "port": port, "protocol": protocol, "settings": settings}}, "outbounds": []object{{"protocol": "freedom", "settings": object{"redirect": recv.Listener.Addr().String()}}}})
			peer, err := xcore.StartInstance("json", config)
			if err != nil {
				t.Fatal("inbound")
			}
			defer peer.Close()
			ns, err := parse(uri)
			if err != nil || len(ns) != 1 {
				t.Fatal("parse")
			}
			n := ns[0]
			d := &driver{nodes: map[string]descriptor{n.ID: n}, check: check.Listener.Addr().String(), tlsConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}}
			for _, mode := range []string{"embedded", "desktop"} {
				if mode == "desktop" && os.Getenv("HVPN_TEST_XRAY") == "" {
					continue
				}
				t.Run(mode, func(t *testing.T) {
					var out core.Driver = d
					if mode == "desktop" {
						out = xray.Driver{Binary: os.Getenv("HVPN_TEST_XRAY"), RootCAs: pool, CheckAddress: d.check, Lookup: func(core.Target) (xray.Outbounds, error) { return n.outbounds(), nil }}
					}
					ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
					defer cancel()
					s, err := out.Open(ctx, core.Target{ProfileID: "test", Node: core.Node{ID: n.ID, Protocol: "xray", Family: n.Family}})
					if err != nil {
						t.Fatal("open")
					}
					defer s.Close()
					cancel()
					client := http.Client{Transport: &http.Transport{TLSClientConfig: d.tlsConfig, DisableKeepAlives: true, DialContext: s.DialContext}, Timeout: 3 * time.Second}
					resp, err := client.Get(check.URL)
					if err != nil {
						t.Fatal("request")
					}
					defer resp.Body.Close()
					buf, _ := io.ReadAll(resp.Body)
					if string(buf) != "via" {
						t.Fatal("wrong egress")
					}
				})
			}
		})
	}
}
