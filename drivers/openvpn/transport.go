package openvpn

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"hvpn/core"
)

// BindRemotes routes only the encrypted OpenVPN transport over the original
// physical link. OpenVPN on macOS cannot bind all transports to an interface.
// Ephemeral, per-remote loopback sockets avoid persistent host-route exceptions.
func BindRemotes(raw Bundle, underlay core.Dialer) (Bundle, func(), error) {
	b, _, err := raw.normalized()
	if err != nil || underlay == nil {
		return Bundle{}, nil, core.ErrConfig
	}
	ctx, cancel := context.WithCancel(context.Background())
	ok := false
	defer func() {
		if !ok {
			cancel()
		}
	}()
	b.Config, err = rewrite(b.Config, func(proto, dest string) (int, error) {
		if strings.HasPrefix(proto, "udp") {
			return forwardUDP(ctx, underlay, proto, dest)
		}
		return forwardTCP(ctx, underlay, proto, dest)
	})
	if err != nil {
		return Bundle{}, nil, err
	}
	ok = true
	return b, cancel, nil
}

func rewrite(body []byte, bind func(string, string) (int, error)) ([]byte, error) {
	lines := strings.Split(string(body), "\n")
	defaults := [2]string{"1194", "udp"}
	remotes := map[int][]string{}
	inline := false
	for i, line := range lines {
		if strings.HasPrefix(line, "<") {
			inline = !strings.HasPrefix(line, "</")
			continue
		}
		if inline || line == "" {
			continue
		}
		args := fields(line)
		if len(args) < 2 {
			continue
		}
		switch args[0] {
		case "proto":
			defaults[1] = args[1]
			lines[i] = ""
		case "port":
			defaults[0] = args[1]
			lines[i] = ""
		case "remote":
			remotes[i] = args[1:]
		}
	}
	if len(remotes) == 0 || len(remotes) > 128 {
		return nil, core.ErrConfig
	}
	for i, args := range remotes {
		if len(args) > 3 {
			return nil, core.ErrConfig
		}
		port, proto := defaults[0], defaults[1]
		if len(args) > 1 {
			port = args[1]
		}
		if len(args) > 2 {
			proto = args[2]
		}
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || n == 0 {
			return nil, core.ErrConfig
		}
		proto = strings.TrimSuffix(proto, "-client")
		local := "udp"
		switch proto {
		case "tcp", "tcp4", "tcp6":
			local = "tcp-client"
		case "udp", "udp4", "udp6":
		default:
			return nil, core.ErrConfig
		}
		p, e := bind(proto, net.JoinHostPort(strings.Trim(args[0], "[]"), port))
		if e != nil {
			return nil, core.ErrBinding
		}
		lines[i] = fmt.Sprintf("remote 127.0.0.1 %d %s", p, local)
	}
	return []byte(strings.Join(lines, "\n")), nil
}

func outside(ctx context.Context, d core.Dialer, proto, dest string) (net.Conn, error) {
	attempt, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	return d.DialContext(attempt, proto, dest)
}
func forwardTCP(ctx context.Context, d core.Dialer, proto, dest string) (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	go func() {
		for {
			local, err := ln.Accept()
			if err != nil {
				return
			}
			remote, err := outside(ctx, d, proto, dest)
			if err != nil {
				_ = local.Close()
				continue
			}
			var once sync.Once
			closePair := func() { once.Do(func() { _ = remote.Close(); _ = local.Close() }) }
			stop := context.AfterFunc(ctx, closePair)
			go func() { _, _ = io.Copy(remote, local); closePair() }()
			_, _ = io.Copy(local, remote)
			closePair()
			stop()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, nil
}
func forwardUDP(ctx context.Context, d core.Dialer, proto, dest string) (int, error) {
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return 0, err
	}
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	go func() {
		buf := make([]byte, 65535)
		var remote net.Conn
		var peer *net.UDPAddr
		defer func() {
			if remote != nil {
				_ = remote.Close()
			}
		}()
		for {
			n, from, err := ln.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if !from.IP.IsLoopback() {
				continue
			}
			if remote == nil || from.Port != peer.Port {
				if remote != nil {
					_ = remote.Close()
				}
				remote, err = outside(ctx, d, proto, dest)
				if err != nil {
					continue
				}
				peer = from
				go func(c net.Conn, a *net.UDPAddr) {
					b := make([]byte, 65535)
					for {
						n, e := c.Read(b)
						if e != nil {
							return
						}
						if _, e = ln.WriteToUDP(b[:n], a); e != nil {
							return
						}
					}
				}(remote, from)
			}
			if _, err = remote.Write(buf[:n]); err != nil {
				_ = remote.Close()
				remote = nil
			}
		}
	}()
	return ln.LocalAddr().(*net.UDPAddr).Port, nil
}
