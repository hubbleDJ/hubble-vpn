package openvpn

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hvpn/core"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--config" {
		os.Exit(child())
	}
	os.Exit(m.Run())
}

// A local OpenVPN management peer. It never creates an interface or dials a VPN.
func child() int {
	if len(os.Args) < 6 || os.Args[2] != "stdin" || os.Args[3] != "--management" || os.Args[5] != "unix" ||
		!strings.Contains(strings.Join(os.Args, " "), "--route-noexec") {
		return 1
	}
	config, err := io.ReadAll(os.Stdin)
	if err != nil || !strings.Contains(string(config), "auth-user-pass") || strings.Contains(string(config), "\nroute ") {
		return 2
	}
	fi, err := os.Stat("credential-0.bin")
	if err != nil || fi.Mode().Perm() != 0600 {
		return 3
	}
	ln, err := net.Listen("unix", os.Args[4])
	if err != nil {
		return 4
	}
	defer ln.Close()
	c, err := ln.Accept()
	if err != nil {
		return 5
	}
	defer c.Close()
	scan := bufio.NewScanner(c)
	for _, cmd := range []string{"state on", "log on all", "hold release"} {
		if !scan.Scan() || scan.Text() != cmd {
			return 6
		}
	}
	_, _ = fmt.Fprintln(c, ">PASSWORD:Need 'Auth' username/password")
	if !scan.Scan() || !strings.HasPrefix(scan.Text(), "username \"Auth\" ") {
		return 7
	}
	if !scan.Scan() || !strings.HasPrefix(scan.Text(), "password \"Auth\" ") {
		return 8
	}
	if strings.Contains(string(config), "deny.invalid") {
		_, _ = fmt.Fprintln(c, ">PASSWORD:Verification Failed: 'Auth'")
		_, _ = io.Copy(io.Discard, c)
		return 0
	}
	n := 1
	if strings.Contains(string(config), "home.invalid") {
		n = 2
	}
	_, _ = fmt.Fprintf(c, ">LOG:1,I,Opened utun device utun%d\n>LOG:2,I,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.%d.0.53'\n>STATE:3,CONNECTED,SUCCESS,10.%d.0.2,192.0.2.1,443\n", n, n, n)
	_, _ = io.Copy(io.Discard, c)
	return 0
}

type testLink struct{ name string }

func (l testLink) Close() error { return nil }
func (l testLink) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	a, b := net.Pipe()
	go func() { defer b.Close(); _, _ = io.WriteString(b, l.name) }()
	return a, nil
}

func TestIndependentProcesses(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	calls := map[string]int{}
	d := Driver{Binary: exe,
		Lookup: func(x core.Target) (Bundle, error) {
			raw := "client\ndev tun\nremote " + x.ProfileID + ".invalid 1194\nca ca.pem\nauth-user-pass\nroute 10.1.0.0 255.255.0.0\n"
			b, _, err := Parse([]byte(raw), func(string) ([]byte, error) { return []byte("fixture"), nil })
			return b, err
		},
		Credentials: func(ctx context.Context, t core.Target) (string, string, error) {
			mu.Lock()
			defer mu.Unlock()
			calls[t.ProfileID]++
			return t.ProfileID, rand.Text(), nil
		},
		Bind: func(i Interface) (Link, error) {
			if len(i.DNS) != 1 || i.DNS[0].As4()[1] != i.Local.As4()[1] {
				return nil, core.ErrBinding
			}
			return testLink{i.Name}, nil
		}}
	profiles := []core.Profile{}
	for _, id := range []string{"office", "home", "deny"} {
		profiles = append(profiles, core.Profile{ID: id, AutoConnect: true,
			Rules: []core.Rule{{Match: core.Domain, Value: id + ".test", Action: core.Via}},
			Nodes: []core.Node{{ID: "one", Protocol: Protocol}}})
	}
	c, err := core.New(core.Config{Profiles: profiles}, map[string]core.Driver{Protocol: d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	failures := c.Start(ctx, nil)
	if len(failures) != 1 || !errors.Is(failures["deny"], core.ErrAuth) {
		t.Fatal(failures)
	}
	for _, id := range []string{"office", "home", "deny"} {
		if calls[id] != 1 {
			t.Fatal("auth duplicated or omitted")
		}
	}
	check := func(id, want string) {
		t.Helper()
		conn, err := c.DialContext(ctx, "tcp", id+".test:443")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		got, err := io.ReadAll(conn)
		if err != nil || string(got) != want {
			t.Fatal("incorrect tunnel", id, err)
		}
	}
	check("office", "utun1")
	check("home", "utun2")
	before, _ := c.Status("home")
	if err = c.Disconnect("office"); err != nil {
		t.Fatal(err)
	}
	after, _ := c.Status("home")
	if before != after || after.Measured {
		t.Fatal("other session changed or synthetic ping")
	}
	check("home", "utun2")
}

func TestAllowlist(t *testing.T) {
	for _, item := range []string{"up hook", "script-security 2", "plugin plugin", "config other", "<connection>", "management 0.0.0.0 99", "route 0.0.0.0 0.0.0.0", "ca ../escape", "dev tap", "daemon", "<ca>\nabc\n</ca>\nlog output"} {
		if _, _, err := Parse([]byte("remote test.invalid\n"+item), nil); err == nil {
			t.Fatal("unsafe config accepted")
		}
	}
	b, meta, err := Parse([]byte("client\nremote \"test.invalid\" \"443\"\nca \"ca name.crt\"\nauth-user-pass unused\nroute 10.1.0.0 255.255.0.0\nroute-ipv6 2001:db8::/32\ndhcp-option DNS 10.1.0.53\n"),
		func(path string) ([]byte, error) {
			if filepath.Base(path) != "ca name.crt" {
				t.Fatal("unexpected file read")
			}
			return []byte("fixture"), nil
		})
	if err != nil || len(meta.Routes) != 2 || len(meta.DNS) != 1 || !meta.NeedsAuth || len(b.Files) != 1 || strings.Contains(string(b.Config), "unused") {
		t.Fatal(err)
	}
}

func TestManagementCancellation(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	go func() { _, _ = io.Copy(io.Discard, b) }()
	stop := context.AfterFunc(ctx, func() { _ = a.Close() })
	defer stop()
	go func() { _, _ = io.WriteString(b, ">PASSWORD:Need 'Auth' username/password\n") }()
	_, err := (Driver{}).handshake(ctx, core.Target{}, a, bufio.NewScanner(a), Metadata{NeedsAuth: true})
	if err != core.ErrAuth {
		t.Fatal(err)
	}
}

func TestPushReport(t *testing.T) {
	var push Push
	push.add([]string{"route", "192.0.2.7", "255.255.255.0"})
	push.add([]string{"route", "0.0.0.0", "0.0.0.0"})
	push.add([]string{"dhcp-option", "DNS", "192.0.2.10"})
	push.add([]string{"dhcp-option", "DOMAIN", "Demo.Invalid."})
	push.add([]string{"dhcp-option", "DOMAIN", "invalid!"})
	if len(push.Routes) != 1 || push.Routes[0] != "192.0.2.0/24" || len(push.Servers) != 1 || len(push.Domains) != 1 || push.Domains[0] != "demo.invalid" {
		t.Fatal("invalid routing report")
	}
}
