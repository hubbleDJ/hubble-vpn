// Package custom implements user-defined egresses over the physical uplink.
package custom

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"hvpn/core"
)

const (
	Bypass = "bypass"
	SSH    = "ssh"
	Home   = "wireguard"
)

type Settings struct {
	Host, User, Key, IP, DNS string
	Port                     int
	All                      bool
}
type Profile struct {
	Settings
	Kind               string
	Seed               []byte
	AWG                map[string]string `json:"-"`
	Addresses, DNSList []netip.Addr      `json:"-"`
	PresharedKey       []byte            `json:"-"`
	AllowedIPs         []netip.Prefix    `json:"-"`
	MTU                int               `json:"-"`
	Keepalive          *int              `json:"-"`
}

func (p Profile) Node() (core.Node, error) {
	if p.Kind == Bypass {
		return core.Node{ID: Bypass, Protocol: Bypass}, nil
	}
	if len(p.Seed) != 32 || p.Port < 1 || p.Port > 65535 || p.Host == "" || strings.ContainsAny(p.Host, " \t\r\n/[]%@") {
		return core.Node{}, core.ErrConfig
	}
	if strings.Contains(p.Host, ":") {
		if _, err := netip.ParseAddr(p.Host); err != nil {
			return core.Node{}, core.ErrConfig
		}
	}
	switch p.Kind {
	case SSH:
		digest, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(p.Key, "SHA256:"))
		if p.User == "" || !strings.HasPrefix(p.Key, "SHA256:") || err != nil || len(digest) != 32 {
			return core.Node{}, core.ErrConfig
		}
	case Home:
		if p.MTU != 0 && (p.MTU < 576 || p.MTU > 9000) || p.Keepalive != nil && (*p.Keepalive < 0 || *p.Keepalive > 65535) {
			return core.Node{}, core.ErrConfig
		}
		addr, _ := netip.ParseAddr(p.IP)
		dns, _ := netip.ParseAddr(p.DNS)
		key, err := base64.StdEncoding.DecodeString(p.Key)
		if (len(p.PresharedKey) != 0 && len(p.PresharedKey) != 32) || err != nil || len(key) != 32 || !addr.IsValid() || !dns.IsValid() || addr.Zone() != "" || dns.Zone() != "" {
			return core.Node{}, core.ErrConfig
		}
		for _, prefix := range p.AllowedIPs {
			if !prefix.IsValid() {
				return core.Node{}, core.ErrConfig
			}
		}
		priv, _ := ecdh.X25519().NewPrivateKey(p.Seed)
		pub, _ := ecdh.X25519().NewPublicKey(key)
		if _, err = priv.ECDH(pub); err != nil {
			return core.Node{}, core.ErrConfig
		}
	default:
		return core.Node{}, core.ErrConfig
	}
	// Retire a live session if its endpoint or identity is edited, not when rules change.
	settings := p.Settings
	settings.All = false
	raw, _ := json.Marshal(settings)
	if p.MTU != 0 || p.Keepalive != nil {
		options, _ := json.Marshal([]any{p.MTU, p.Keepalive})
		raw = append(raw, options...)
	}
	for _, prefix := range p.AllowedIPs {
		raw = append(raw, prefix.Masked().String()...)
		raw = append(raw, 0)
	}
	awg, family, err := p.AWGConfig()
	if err != nil {
		return core.Node{}, err
	}
	if p.Kind != Home {
		family = p.Kind
	}
	raw = append(raw, awg...)
	for _, values := range [][]netip.Addr{p.Addresses, p.DNSList} {
		for _, v := range values {
			if !v.IsValid() || v.Zone() != "" || v.IsMulticast() || v.IsUnspecified() {
				return core.Node{}, core.ErrConfig
			}
		}
	}
	if len(p.Addresses)+len(p.DNSList) > 0 {
		extra, _ := json.Marshal([]any{p.Addresses, p.DNSList})
		raw = append(raw, extra...)
	}
	hash := sha256.Sum256(append(append(raw, p.PublicKey()...), p.PresharedKey...))
	return core.Node{ID: hex.EncodeToString(hash[:16]), Protocol: p.Kind, Family: family}, nil
}

func (p Profile) PublicKey() string {
	if len(p.Seed) != 32 {
		return ""
	}
	switch p.Kind {
	case SSH:
		pub, _ := ssh.NewPublicKey(ed25519.NewKeyFromSeed(p.Seed).Public())
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	case Home:
		k, _ := ecdh.X25519().NewPrivateKey(p.Seed)
		return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	}
	return ""
}

type Driver struct {
	Profiles map[string]Profile
	Direct   core.Dialer
	IPMode   string
}

func (Driver) Probe(context.Context, core.Target) (time.Duration, error) {
	return 0, core.ErrUnmeasured
}
func (d Driver) Open(ctx context.Context, t core.Target) (core.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, ok := d.Profiles[t.ProfileID]
	n, err := p.Node()
	if !ok || err != nil || n != t.Node {
		return nil, core.ErrConfig
	}
	if d.Direct == nil {
		return nil, core.ErrNoDirect
	}
	if p.Kind == Bypass {
		return &direct{d.Direct, d.IPMode}, nil
	}
	addr := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	if p.Kind == Home {
		if d.IPMode == "ipv6" && !strings.Contains(p.IP, ":") && len(p.Addresses) == 0 {
			return nil, core.ErrConfig
		}
		return p.home(ctx, d.Direct, addr)
	}
	socket, err := d.Direct.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { socket.Close() })
	defer stop()
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(p.Seed))
	if err != nil {
		socket.Close()
		return nil, core.ErrConfig
	}
	mismatch := false
	conn, ch, req, err := ssh.NewClientConn(socket, addr, &ssh.ClientConfig{
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		User:              p.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			if ssh.FingerprintSHA256(k) != p.Key {
				mismatch = true
				return core.ErrHostKey
			}
			return nil
		},
	})
	if err != nil {
		socket.Close()
		if mismatch {
			return nil, core.ErrHostKey
		}
		return nil, core.ErrSSH
	}
	if !stop() {
		conn.Close()
		return nil, ctx.Err()
	}
	s := &tunnel{Client: ssh.NewClient(conn, ch, req), done: make(chan struct{}), endpoint: addr, out: direct{d.Direct, d.IPMode}}
	go func() { _ = s.Wait(); close(s.done) }()
	return s, nil
}

type direct struct {
	dialer core.Dialer
	mode   string
}

func (s *direct) Done() <-chan struct{} { return nil }
func (s *direct) Close() error          { return nil }
func (s *direct) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.mode == "ipv4" || s.mode == "ipv6" {
		if len(network) == 3 {
			network += s.mode[3:]
		} else if !strings.HasSuffix(network, s.mode[3:]) {
			return nil, core.ErrBlocked
		}
	}
	return s.dialer.DialContext(ctx, network, addr)
}

type tunnel struct {
	*ssh.Client
	done     chan struct{}
	endpoint string
	out      direct
}

func (s *tunnel) DirectEndpoint() string { return s.endpoint }
func (s *tunnel) Done() <-chan struct{}  { return s.done }
func (s *tunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, core.ErrNetwork
	}
	if strings.EqualFold(addr, s.endpoint) {
		return s.out.DialContext(ctx, network, addr)
	}
	return s.Client.DialContext(ctx, "tcp", addr)
}
