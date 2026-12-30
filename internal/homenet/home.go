// Package homenet identifies a physical LAN, independent of Wi-Fi names and VPN routes.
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

// Unknown networks never grant a home exemption.
func Allows(rule, identity string) bool {
	if rule == "" {
		return true
	}
	mode, home, _ := strings.Cut(rule, "|")
	return Valid(rule) && ((mode == "home") == (identity == home))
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
