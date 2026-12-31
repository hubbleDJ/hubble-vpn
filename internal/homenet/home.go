// Package homenet matches user-selected properties of the physical network.
package homenet

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Link is formed only from the OS default gateway and the interface's on-link prefix.
func Link(gateway, cidr string) string {
	ip, err := netip.ParseAddr(gateway)
	p, perr := netip.ParsePrefix(cidr)
	if err != nil || perr != nil || !ip.Is4() || !ip.IsPrivate() || !p.Contains(ip) || p.Bits() < 8 || p.Bits() > 30 {
		return ""
	}
	return ip.String() + "|" + p.Masked().String()
}

func Valid(rule string) bool {
	if rule == "" {
		return true
	}
	s := strings.Split(rule, "|")
	if len(s) != 4 || (s[0] != "away" && s[0] != "home") || len(s[3]) != 64 || Link(s[1], s[2]) != s[1]+"|"+s[2] {
		return false
	}
	_, err := hex.DecodeString(s[3])
	return err == nil && strings.ToLower(s[3]) == s[3]
}

// Network is both an observation and a pattern. A missing observation never
// satisfies a selected field. Names are labels only, not identifiers.
type Network struct {
	Name        string `json:"name,omitempty"`
	SSID        string `json:"ssid,omitempty"`
	MAC         string `json:"mac,omitempty"`
	Gateway     string `json:"gateway,omitempty"`
	Subnet      string `json:"subnet,omitempty"`
	Certificate string `json:"certificate,omitempty"`
}
type Filter struct {
	Network
	Exclude bool `json:"exclude,omitempty"`
}

func Legacy(rule string) []Filter {
	if !Valid(rule) || rule == "" {
		return nil
	}
	s := strings.Split(rule, "|")
	return []Filter{{Network: Network{Name: "Сеть " + s[2], Gateway: s[1], Subnet: s[2], Certificate: s[3]}, Exclude: s[0] == "away"}}
}

func ValidFilters(filters []Filter) bool {
	if len(filters) > 128 {
		return false
	}
	seen := map[Network]bool{}
	for _, f := range filters {
		n := f.Network
		if strings.TrimSpace(n.Name) == "" || len([]rune(n.Name)) > 80 || len(n.SSID) > 32 || strings.ContainsAny(n.Name+n.SSID, "\r\n\x00") {
			return false
		}
		n.Name = ""
		if n == (Network{}) || seen[n] {
			return false
		}
		seen[n] = true
		if n.MAC != "" {
			m, err := net.ParseMAC(n.MAC)
			if err != nil || len(m) != 6 || m.String() != n.MAC || m[0]&1 != 0 || n.MAC == "00:00:00:00:00:00" {
				return false
			}
		}
		if n.Gateway != "" || n.Subnet != "" {
			if Link(n.Gateway, n.Subnet) != n.Gateway+"|"+n.Subnet {
				return false
			}
		}
		if n.Certificate != "" {
			if _, err := hex.DecodeString(n.Certificate); err != nil || len(n.Certificate) != 64 || strings.ToLower(n.Certificate) != n.Certificate {
				return false
			}
		}
	}
	return true
}

func (n Network) matchesLink(o Network) bool {
	return (n.SSID == "" || n.SSID == o.SSID) && (n.MAC == "" || n.MAC == o.MAC) &&
		(n.Gateway == "" || n.Gateway == o.Gateway && n.Subnet == o.Subnet)
}

func NeedsCertificate(filters []Filter, o Network) bool {
	for _, f := range filters {
		if f.Certificate != "" && f.matchesLink(o) {
			return true
		}
	}
	return false
}

func Allows(filters []Filter, o Network) bool {
	var restricted, allowed bool
	for _, f := range filters {
		if !f.Exclude {
			restricted = true
		}
		if f.matchesLink(o) && (f.Certificate == "" || f.Certificate == o.Certificate) {
			if f.Exclude {
				return false
			}
			allowed = true
		}
	}
	return !restricted || allowed
}

type Dial func(context.Context, string, string) (net.Conn, error)

// Identify performs just a TLS handshake, with no HTTP request or credentials.
// The user enrolls the certificate locally. Subsequent comparisons use its
// exact digest, since router certificates are commonly self-signed.
func Identify(ctx context.Context, link string, dial Dial) string {
	gateway, prefix, ok := strings.Cut(link, "|")
	if !ok || Link(gateway, prefix) != link {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	conn, err := dial(ctx, "tcp4", net.JoinHostPort(gateway, "443"))
	if err != nil {
		return ""
	}
	defer conn.Close()
	client := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}) // certificate pin, no PKI
	if client.HandshakeContext(ctx) != nil {
		return ""
	}
	certs := client.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}
	pin := sha256.Sum256(certs[0].Raw)
	return link + "|" + hex.EncodeToString(pin[:])
}
