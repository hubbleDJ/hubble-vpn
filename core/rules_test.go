package core_test

import (
	"context"
	"net"
	"testing"

	"hvpn/core"
)

func TestPolicy(t *testing.T) {
	x, y := profile("x"), profile("y")
	x.Rules = []core.Rule{
		{Action: core.Via, Match: core.DomainSuffix, Value: "Example.test."},
		{Action: core.Ignore, Match: core.DomainSuffix, Value: "pass.example.test"},
		{Action: core.Block, Match: core.Domain, Value: "deny.pass.example.test"},
		{Action: core.Via, Match: core.CIDR, Value: "10.1.0.0/16"},
		{Action: core.Via, Match: core.CIDR, Value: "2001:db8::/32"},
	}
	y.Rules = []core.Rule{
		{Action: core.Via, Match: core.DomainSuffix, Value: "example.test"},
		{Action: core.Via, Match: core.CIDR, Value: "10.0.0.0/8"},
	}
	c := create(t, core.Config{Profiles: []core.Profile{x, y}, Block: []core.Rule{
		{Action: core.Block, Match: core.DomainSuffix, Value: "deny.test"},
		{Action: core.Block, Match: core.Domain, Value: "example.test"},
	}}, fakeDriver{})
	x.Rules[0].Value = "mutated.test"
	x.Nodes[0].Disabled = true
	if failed := c.Start(t.Context(), nil); len(failed) > 0 {
		t.Fatal(failed)
	}
	check := func(host, profile string, want core.Action) {
		t.Helper()
		route, err := c.Route(host)
		if err != nil || route.ProfileID != profile || route.Action != want {
			t.Error(host, route, err)
		}
	}
	check("example.test", "x", core.Via)
	check("API.example.TEST.", "x", core.Via)
	check("notexample.test", core.General, core.Direct)
	check("pass.example.test", "y", core.Via)
	check("deny.pass.example.test", "x", core.Block)
	check("10.1.2.3", "x", core.Via)
	check("::ffff:10.1.2.3", "x", core.Via)
	check("10.2.3.4", "y", core.Via)
	check("2001:db8::1", "x", core.Via)
	check("sub.deny.test", core.General, core.Block)
	if err := c.Disconnect("x"); err != nil {
		t.Fatal(err)
	}
	check("10.1.2.3", "y", core.Via)
	check("example.test", "y", core.Via)
	check("deny.pass.example.test", "x", core.Block)
	if err := c.Disconnect("y"); err != nil {
		t.Fatal(err)
	}
	check("example.test", core.General, core.Block)
}

func TestFailClosed(t *testing.T) {
	x := profile("x")
	x.Rules = append(x.Rules, core.Rule{Action: core.Block, Match: core.Domain, Value: "bad.test"})
	c := create(t, core.Config{Profiles: []core.Profile{x}}, fakeDriver{})
	if err := c.Connect(t.Context(), "x"); err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]error{
		"bad.test:443": core.ErrBlocked, "free.test:443": core.ErrNoDirect,
		"x.test:443": core.ErrNetwork, "bad.test..:443": core.ErrDestination,
		"x.test:0": core.ErrDestination, "invalid": core.ErrDestination,
	} {
		if _, err := c.DialContext(t.Context(), "tcp", addr); err != want {
			t.Error(addr, err, want)
		}
	}
}

func TestRejectInvalidConfig(t *testing.T) {
	for _, cfg := range []core.Config{
		{Profiles: []core.Profile{profile("a"), profile("a")}},
		{Profiles: []core.Profile{profile(core.General)}},
		{Block: []core.Rule{{Action: core.Via, Match: core.All}}},
		{Block: []core.Rule{{Action: core.Block, Match: core.CIDR, Value: "not/cidr"}}},
		{Profiles: []core.Profile{{ID: "a", Nodes: []core.Node{{ID: "a", Protocol: "a"}, {ID: "a", Protocol: "b"}}}}},
		{ParallelProbes: -1},
	} {
		if _, err := core.New(cfg, nil, nil); err == nil {
			t.Fatal("accepted invalid config")
		}
	}
}

func TestDisconnectClosesLateSocket(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	entered := make(chan struct{})
	release := make(chan struct{})
	session := &fakeSession{dial: func(context.Context, string, string) (net.Conn, error) {
		close(entered)
		<-release
		return a, nil
	}}
	c := create(t, core.Config{Profiles: []core.Profile{profile("x")}}, fakeDriver{
		open: func(context.Context, core.Target) (core.Session, error) { return session, nil }})
	if err := c.Connect(t.Context(), "x"); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := c.DialContext(t.Context(), "tcp", "x.test:443"); result <- err }()
	receive(t, entered)
	if err := c.Disconnect("x"); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := receive(t, result); err != core.ErrLost {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("x")); err == nil {
		t.Fatal("socket leaked")
	}
}

func TestDirectIsExplicitAndIndependent(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	direct := &fakeSession{dial: func(_ context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != "public.test:80" {
			t.Fatal("unexpected direct dial", network, addr)
		}
		return a, nil
	}}
	c, err := core.New(core.Config{Profiles: []core.Profile{profile("x")}}, map[string]core.Driver{"test": fakeDriver{}}, direct)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Connect(t.Context(), "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DialContext(t.Context(), "tcp", "x.test:443"); err != core.ErrNetwork {
		t.Fatal("dial leaked to direct", err)
	}
	sock, err := c.DialContext(t.Context(), "tcp", "public.test:80")
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	if err := c.Disconnect("x"); err != nil {
		t.Fatal(err)
	}
	write := make(chan error, 1)
	go func() { _, err := b.Write([]byte("hi")); write <- err }()
	var buf [2]byte
	if n, err := sock.Read(buf[:]); err != nil || n != len(buf) || string(buf[:]) != "hi" {
		t.Fatal(n, err)
	}
	if err := receive(t, write); err != nil {
		t.Fatal(err)
	}
	if s := status(t, c, core.General); s.Received != 2 || s.Sent != 0 {
		t.Fatal(s)
	}
}

func TestDualDefaultsCoverNamesExceptExclusions(t *testing.T) {
	for _, both := range []bool{false, true} {
		p := profile("vpn")
		p.Rules = []core.Rule{
			{Match: core.CIDR, Value: "0.0.0.0/0", Action: core.Via},
			{Match: core.DomainSuffix, Value: "ru", Action: core.Ignore},
			{Match: core.CIDR, Value: "10.0.0.0/8", Action: core.Ignore},
			{Match: core.Domain, Value: "blocked.ru", Action: core.Block},
		}
		names := core.Direct
		if both {
			p.Rules = append(p.Rules, core.Rule{Match: core.CIDR, Value: "::/0", Action: core.Via})
			names = core.Via
		}
		c := create(t, core.Config{Profiles: []core.Profile{p}}, fakeDriver{})
		if err := c.Connect(t.Context(), p.ID); err != nil {
			t.Fatal(err)
		}
		for host, want := range map[string]core.Action{"youtube.com": names, "i.ytimg.com": names, "www.instagram.com": names, "web.telegram.org": names, "2001:db8::1": names, "192.0.2.1": core.Via, "10.0.0.1": core.Direct, "service.ru": core.Direct, "blocked.ru": core.Block} {
			if actual, err := c.Route(host); err != nil || actual.Action != want {
				t.Error(both, host, actual, err)
			}
		}
	}
}
