package openvpn

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"hvpn/core"
	"hvpn/internal/engine"
)

// Push contains only parsed routing metadata. Raw management messages can
// contain authentication material and never leave the privileged process.
type Push struct {
	Received                 bool
	Routes, Servers, Domains []string
}

var domainPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)

func (p *Push) add(words []string) {
	if len(words) < 2 {
		return
	}
	switch words[0] {
	case "route", "route-ipv6":
		if net, ok := route(words[0], words[1:]); ok && len(p.Routes) < 500 {
			p.Routes = append(p.Routes, net.String())
		}
	case "dhcp-option":
		if len(words) != 3 {
			return
		}
		switch words[1] {
		case "DOMAIN", "DOMAIN-SEARCH":
			if domainPattern.MatchString(words[2]) && len(p.Domains) < 128 {
				p.Domains = append(p.Domains, strings.ToLower(strings.TrimSuffix(words[2], ".")))
			}
		case "DNS", "DNS6":
			if ip, e := netip.ParseAddr(words[2]); e == nil && validDNS(ip) && len(p.Servers) < 128 {
				p.Servers = append(p.Servers, ip.String())
			}
		}
	}
}

type Interface struct {
	Push   Push
	IPMode string
	Name   string
	Local  netip.Addr
	DNS    []netip.Addr
}

// Link MUST bind both data and name resolution to this one tunnel.
type Link interface {
	core.Dialer
	Close() error
}

type Driver struct {
	IPMode      string
	Binary      string
	Lookup      func(core.Target) (Bundle, error)
	Credentials func(context.Context, core.Target) (username, password string, err error)
	Bind        func(Interface) (Link, error)
	// Android management requests are handled by the owner of the virtual link.
	// The callback is private to one Open attempt. Desktop clients leave it nil.
	NeedOK func(*net.UnixConn, string, string, *Interface) error
}

// Neither UDP connect nor replaying an OTP is a valid OpenVPN health probe.
func (Driver) Probe(context.Context, core.Target) (time.Duration, error) {
	return 0, core.ErrUnmeasured
}

type session struct {
	Link
	proc    *engine.Process
	control net.Conn
	dir     string
	done    chan struct{}
	once    sync.Once
	err     error
}

func (s *session) Done() <-chan struct{} { return s.done }
func (s *session) Close() error {
	s.once.Do(func() {
		defer close(s.done)
		if s.control != nil {
			_ = s.control.Close()
		}
		if s.Link != nil && s.Link.Close() != nil {
			s.err = core.ErrCleanup
		}
		if s.proc != nil {
			_ = s.proc.Close()
		}
		if os.RemoveAll(s.dir) != nil {
			s.err = core.ErrCleanup
		}
	})
	return s.err
}

func (d Driver) Open(ctx context.Context, t core.Target) (core.Session, error) {
	if d.Lookup == nil {
		return nil, core.ErrConfig
	}
	if d.Bind == nil {
		return nil, core.ErrBinding
	}
	raw, err := d.Lookup(t)
	if err != nil {
		return nil, core.ErrConfig
	}
	b, meta, err := raw.normalized()
	if err != nil {
		return nil, err
	}
	if meta.NeedsAuth && d.Credentials == nil {
		return nil, core.ErrAuth
	}
	base := os.TempDir()
	if len(base) > 60 {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "hvpn-")
	if err != nil {
		return nil, core.ErrEngine
	}
	s := &session{dir: dir, done: make(chan struct{})}
	ok := false
	defer func() {
		if !ok {
			_ = s.Close()
		}
	}()
	for name, data := range b.Files {
		if os.WriteFile(filepath.Join(dir, name), data, 0600) != nil {
			return nil, core.ErrEngine
		}
	}
	socket := filepath.Join(dir, "control.sock")
	args := []string{"--config", "stdin", "--management", socket, "unix", "--management-hold", "--management-query-passwords",
		"--management-forget-disconnect", "--management-signal", "--remap-usr1", "SIGTERM",
		"--script-security", "1", "--auth-retry", "none", "--auth-nocache", "--verb", "3",
		"--nobind", "--route-noexec", "--pull-filter", "ignore", "redirect-gateway", "--pull-filter", "ignore", "redirect-ipv6",
		"--pull-filter", "ignore", "redirect-private"}
	if d.NeedOK != nil {
		args = append(args, "--tmp-dir", dir)
	}
	// OpenVPN accepts a config on stdin with the literal name "stdin".
	s.proc, err = engine.Start(ctx, d.Binary, dir, b.Config, args...)
	if err != nil {
		return nil, err
	}
	err = s.proc.Await(ctx, func() bool {
		c, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
		if err != nil {
			return false
		}
		s.control = c
		return true
	})
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.control.Close() })
	defer stop()
	reader := bufio.NewScanner(s.control)
	reader.Buffer(make([]byte, 4096), 256<<10)
	info, err := d.handshake(ctx, t, s.control, reader, meta)
	if err != nil {
		return nil, err
	}
	// Android establishes a fresh process for every reconnect. The TLS
	// context is loaded now. Never leave certificate files for the lifetime
	// of a mobile session, which can be killed without a shutdown callback.
	if d.NeedOK != nil {
		for name := range b.Files {
			if os.Remove(filepath.Join(dir, name)) != nil {
				return nil, core.ErrCleanup
			}
		}
	}
	s.Link, err = d.Bind(info)
	if err != nil || s.Link == nil {
		return nil, core.ErrBinding
	}
	if !stop() || ctx.Err() != nil {
		return nil, context.Canceled
	}
	ok = true
	go s.watch(reader)
	return s, nil
}

var interfaceLog = regexp.MustCompile("^(?:Opened utun device |TUN/TAP device )(utun[0-9]+|tun[0-9]+)(?: |$)")

func (d Driver) handshake(ctx context.Context, t core.Target, c net.Conn, r *bufio.Scanner, m Metadata) (Interface, error) {
	info := Interface{DNS: m.DNS, IPMode: d.IPMode}
	if _, err := fmt.Fprint(c, "state on\nlog on all\nhold release\n"); err != nil {
		return info, core.ErrEngine
	}
	sent := false
	for r.Scan() {
		line := r.Text()
		switch {
		case strings.HasPrefix(line, ">NEED-OK:"):
			conn, ok := c.(*net.UnixConn)
			kind, rest, found := strings.Cut(strings.TrimPrefix(line, ">NEED-OK:Need '"), "' confirmation MSG:")
			if !found || !ok || d.NeedOK == nil || d.NeedOK(conn, kind, rest, &info) != nil {
				return info, core.ErrBinding
			}
		case strings.HasPrefix(line, ">PASSWORD:Need 'Auth'"):
			if sent || !m.NeedsAuth || d.Credentials == nil {
				return info, core.ErrAuth
			}
			u, p, err := d.Credentials(ctx, t)
			if err != nil || u == "" || p == "" || len(u) > 256 || len(p) > 1024 || strings.ContainsAny(u+p, "\x00\r\n") {
				return info, core.ErrAuth
			}
			sent = true
			if _, err := fmt.Fprintf(c, "username \"Auth\" %s\npassword \"Auth\" %s\n", quote(u), quote(p)); err != nil {
				return info, core.ErrEngine
			}
		case strings.HasPrefix(line, ">PASSWORD:Need"), strings.HasPrefix(line, ">PASSWORD:Verification Failed"), strings.Contains(line, "AUTH_FAILED"):
			return info, core.ErrAuth
		case strings.HasPrefix(line, ">LOG:"):
			parts := strings.SplitN(line, ",", 3)
			if len(parts) != 3 {
				continue
			}
			msg := parts[2]
			if match := interfaceLog.FindStringSubmatch(msg); match != nil {
				info.Name = match[1]
			}
			if _, payload, ok := strings.Cut(msg, "PUSH_REPLY,"); ok {
				info.Push.Received = true
				for _, field := range strings.Split(payload, ",") {
					words := strings.Fields(strings.Trim(field, "' "))
					info.Push.add(words)
					if len(words) == 3 && words[0] == "dhcp-option" && (words[1] == "DNS" || words[1] == "DNS6") {
						if ip, e := netip.ParseAddr(words[2]); e == nil && validDNS(ip) {
							info.DNS = append(info.DNS, ip)
						}
					}
				}
			}
		case strings.HasPrefix(line, ">STATE:"):
			fields := strings.Split(line, ",")
			if len(fields) < 3 {
				continue
			}
			if fields[1] == "EXITING" || fields[1] == "RECONNECTING" {
				return info, core.ErrOpen
			}
			if fields[1] == "CONNECTED" && fields[2] == "SUCCESS" {
				if len(fields) < 4 || info.Name == "" {
					return info, core.ErrBinding
				}
				ip, err := netip.ParseAddr(fields[3])
				if err != nil || !ip.IsValid() || ip.IsUnspecified() {
					return info, core.ErrBinding
				}
				info.Local = ip
				return info, nil
			}
		case strings.HasPrefix(line, ">FATAL:"), strings.HasPrefix(line, "ERROR:"):
			return info, core.ErrEngine
		}
	}
	return info, core.ErrEngine
}

func quote(s string) string {
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(s) + "\""
}

// A new tunnel or renewed authentication requires a fresh session identity.
func (s *session) watch(r *bufio.Scanner) {
	defer s.Close()
	for r.Scan() {
		line := r.Text()
		if strings.HasPrefix(line, ">PASSWORD:") || strings.HasPrefix(line, ">FATAL:") {
			return
		}
		if strings.HasPrefix(line, ">STATE:") {
			f := strings.Split(line, ",")
			if len(f) > 1 && f[1] != "CONNECTED" {
				return
			}
		}
	}
}
