package custom

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	ac "github.com/amnezia-vpn/amneziawg-go/conn"
	ad "github.com/amnezia-vpn/amneziawg-go/device"
	"golang.org/x/crypto/ssh"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"hvpn/core"
)

func seed() []byte { k := make([]byte, 32); rand.Read(k); return k }
func connect(t *testing.T, p Profile) (core.Session, error) {
	t.Helper()
	n, err := p.Node()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	d := Driver{Profiles: map[string]Profile{"test": p}, Direct: &net.Dialer{}}
	return d.Open(ctx, core.Target{ProfileID: "test", Node: n})
}
func echo(t *testing.T, s core.Session, network, addr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	c, err := s.DialContext(ctx, network, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	context.AfterFunc(ctx, func() { c.Close() })
	if _, err = c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err = io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatal("echo failed", err)
	}
}
func TestSSH(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	host, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed()))
	if err != nil {
		t.Fatal(err)
	}
	p := Profile{Kind: SSH, Seed: seed(), Settings: Settings{User: "test", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Key: ssh.FingerprintSHA256(host.PublicKey())}}
	public := p.PublicKey()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() != "test" || strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) != public {
			return nil, core.ErrAuth
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	go func() {
		for i := 0; i < 2; i++ {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			client, ch, req, err := ssh.NewServerConn(raw, cfg)
			if err != nil {
				raw.Close()
				continue
			}
			go ssh.DiscardRequests(req)
			for c := range ch {
				if c.ChannelType() != "direct-tcpip" {
					c.Reject(ssh.UnknownChannelType, "")
					continue
				}
				pipe, r, err := c.Accept()
				if err != nil {
					break
				}
				go ssh.DiscardRequests(r)
				go func() { defer pipe.Close(); io.Copy(pipe, pipe) }()
			}
			client.Close()
		}
	}()
	bad := p
	bad.Key = "SHA256:" + base64.RawStdEncoding.EncodeToString(seed())
	if _, err = connect(t, bad); !errors.Is(err, core.ErrHostKey) {
		t.Fatal("untrusted host", err)
	}
	session, err := connect(t, p)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	echo(t, session, "tcp", "internal.test:8080")
	if _, err = session.DialContext(t.Context(), "udp", "internal.test:53"); !errors.Is(err, core.ErrNetwork) {
		t.Fatal("unexpected UDP fallback")
	}
}

func TestHome(t *testing.T) {
	for _, kind := range []string{"wireguard", "awg1", "awg15", "awg2"} {
		t.Run(kind, func(t *testing.T) { exercisePeer(t, kind) })
	}
}
func exercisePeer(t *testing.T, kind string) {
	router := Profile{Kind: Home, Seed: seed()}
	p := Profile{Kind: Home, Seed: seed(), Settings: Settings{Host: "127.0.0.1", DNS: "10.77.0.1", IP: "10.77.0.2", Key: router.PublicKey()}}
	tun, n, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(p.DNS)}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	var dev wgDevice
	p.PresharedKey = seed()
	if kind == "wireguard" {
		dev = device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	} else {
		p.AWG = map[string]string{"jc": "2", "jmin": "10", "jmax": "20", "s1": "5", "s2": "12", "h1": "83", "h2": "104", "h3": "153", "h4": "199"}
		if kind == "awg15" {
			p.AWG["i1"] = "<b 0x0102>"
		}
		if kind == "awg2" {
			p.AWG["s3"] = "7"
			p.AWG["s4"] = "8"
			p.AWG["h1"] = "83-95"
		}
		dev = ad.NewDevice(awgTunnel(tun), ac.NewDefaultBind(), ad.NewLogger(ad.LogLevelSilent, ""))
	}
	prefix, detected, err := p.AWGConfig()
	if err != nil || detected != kind {
		t.Fatal("bad version")
	}
	defer dev.Close()
	pub, _ := base64.StdEncoding.DecodeString(p.PublicKey())
	if dev.IpcSet(prefix+fmt.Sprintf("private_key=%x\npublic_key=%x\npreshared_key=%x\nallowed_ip=%s/32\n", router.Seed, pub, p.PresharedKey, p.IP)) != nil || dev.Up() != nil {
		t.Fatal("test peer setup")
	}
	var buf bytes.Buffer
	if dev.IpcGetOperation(&buf) != nil {
		t.Fatal("test peer state")
	}
	for _, line := range strings.Split(buf.String(), "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			p.Port, _ = strconv.Atoi(v)
		}
	}
	addr := netip.MustParseAddrPort("10.77.0.1:8765")
	server, err := n.ListenTCPAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		c, err := server.Accept()
		if err == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	udp, err := n.ListenUDPAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		b := make([]byte, 16)
		n, a, err := udp.ReadFrom(b)
		if err == nil {
			udp.WriteTo(b[:n], a)
		}
	}()
	session, err := connect(t, p)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	echo(t, session, "tcp", addr.String())
	echo(t, session, "udp", addr.String())
}
