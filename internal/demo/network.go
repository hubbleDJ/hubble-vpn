// Package demo provides a completely in-memory network for examples and tests.
// No socket is bound, no host is looked up, and no existing VPN is contacted.
package demo

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"hvpn/core"
	"hvpn/drivers/proxy"
)

const (
	Office   = "127.0.0.1:10001"
	Home     = "127.0.0.1:10002"
	Personal = "127.0.0.1:10003"
)

type Network struct{}

func (Network) DialContext(ctx context.Context, network, endpoint string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var name string
	var accept func(net.Conn) (string, error)
	switch endpoint {
	case Office:
		name, accept = "office", acceptSOCKS
	case Home:
		name, accept = "home", acceptSOCKS
	case Personal:
		name, accept = "personal", acceptHTTP
	default:
		return nil, errors.New("unknown demo endpoint")
	}
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		_ = b.SetDeadline(time.Now().Add(10 * time.Second))
		address, err := accept(b)
		if err != nil {
			return
		}
		_ = b.SetDeadline(time.Time{})
		r := bufio.NewReader(b)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if _, err = fmt.Fprintf(b, "%s %s %s", name, address, line); err != nil {
				return
			}
		}
	}()
	return a, nil
}

func acceptSOCKS(c net.Conn) (string, error) {
	var request [4]byte
	fail := errors.New("unexpected SOCKS5 handshake")
	if _, err := io.ReadFull(c, request[:3]); err != nil || request != [4]byte{5, 1, 0, 0} {
		return "", fail
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return "", err
	}
	if _, err := io.ReadFull(c, request[:]); err != nil || request[0] != 5 || request[1] != 1 || request[2] != 0 {
		return "", fail
	}
	var host string
	switch request[3] {
	case 1, 4:
		n := 4
		if request[3] == 4 {
			n = 16
		}
		addr := make([]byte, n)
		if _, err := io.ReadFull(c, addr); err != nil {
			return "", err
		}
		ip, _ := netip.AddrFromSlice(addr)
		host = ip.String()
	case 3:
		if _, err := io.ReadFull(c, request[:1]); err != nil {
			return "", err
		}
		domain := make([]byte, request[0])
		if _, err := io.ReadFull(c, domain); err != nil {
			return "", err
		}
		host = string(domain)
	default:
		return "", fail
	}
	if _, err := io.ReadFull(c, request[:2]); err != nil {
		return "", err
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(request[:2])))
	_, err := c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 1, 1})
	return net.JoinHostPort(host, port), err
}

func acceptHTTP(c net.Conn) (string, error) {
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return "", err
	}
	defer req.Body.Close()
	if req.Method != http.MethodConnect {
		return "", errors.New("expected CONNECT")
	}
	_, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	return req.Host, err
}

func New() (*core.Core, error) {
	drivers := make(map[string]core.Driver)
	for _, proto := range []string{proxy.SOCKS5, proxy.HTTPConnect} {
		d, err := proxy.New(proto, "probe.test:443", Network{})
		if err != nil {
			return nil, err
		}
		drivers[proto] = d
	}
	profile := func(id, proto, addr string) core.Profile {
		return core.Profile{ID: id, AutoConnect: true,
			Rules: []core.Rule{{Action: core.Via, Match: core.DomainSuffix, Value: id + ".test"}},
			Nodes: []core.Node{{ID: "primary", Protocol: proto, Address: addr}}}
	}
	office := profile("office", proxy.SOCKS5, Office)
	home := profile("home", proxy.SOCKS5, Home)
	personal := profile("personal", proxy.HTTPConnect, Personal)
	return core.New(core.Config{Profiles: []core.Profile{office, home, personal}}, drivers, nil)
}

func Echo(conn net.Conn) (string, error) {
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return "", err
	}
	if _, err := io.WriteString(conn, "ping\n"); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	return strings.TrimSpace(line), err
}
