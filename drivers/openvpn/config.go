// Package openvpn runs one supervised OpenVPN client per active egress.
package openvpn

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"hvpn/core"
)

const Protocol = "openvpn"

// Bundle contains secrets. It is never included in status or diagnostics.
type Bundle struct {
	Config []byte
	Files  map[string][]byte
}
type Metadata struct {
	Routes    []netip.Prefix
	Domains   []string
	DNS       []netip.Addr
	NeedsAuth bool
}

const allowed = " client remote remote-random proto dev dev-type nobind bind port lport persist-key persist-tun resolv-retry reneg-sec reneg-bytes reneg-pkts verb mute mute-replay-warnings cipher data-ciphers data-ciphers-fallback auth auth-nocache auth-user-pass verify-x509-name remote-cert-tls remote-cert-ku remote-cert-eku tls-version-min tls-version-max tls-cipher tls-ciphersuites tls-timeout hand-window tran-window key-direction explicit-exit-notify route route-ipv6 route-metric route-delay route-gateway route-ipv6-gateway pull route-method connect-retry connect-retry-max connect-timeout server-poll-timeout float ping ping-restart ping-exit keepalive sndbuf rcvbuf tun-mtu link-mtu mssfix fragment fast-io tcp-nodelay topology ifconfig ifconfig-ipv6 compress comp-lzo allow-compression tls-client dhcp-option "
const inline = " ca cert key tls-auth tls-crypt tls-crypt-v2 "
const files = inline + " extra-certs pkcs12 "

func contains(options, name string) bool {
	return name != "" && !strings.ContainsAny(name, " \t") && strings.Contains(options, " "+name+" ")
}

// Parse applies an allowlist and snapshots certificate files. No user-supplied
// script, nested config, auth file, working directory or management option is used.
func Parse(data []byte, read func(string) ([]byte, error)) (Bundle, Metadata, error) {
	var meta Metadata
	bad := func() (Bundle, Metadata, error) { return Bundle{}, Metadata{}, core.ErrConfig }
	if len(data) > 4<<20 || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return bad()
	}
	bundle := Bundle{Files: map[string][]byte{}}
	var out strings.Builder
	var block string
	var remote, dev bool
	size := len(data)
	for _, line := range strings.Split(strings.TrimPrefix(string(data), "\ufeff"), "\n") {
		raw := strings.TrimSuffix(line, "\r")
		if strings.ContainsRune(raw, '\r') || len(raw) > 8192 {
			return bad()
		}
		line = strings.TrimSpace(raw)
		if block != "" {
			if line == "</"+block+">" {
				block = ""
			} else if strings.Contains(line, "<") {
				return bad()
			}
			out.WriteString(line + "\n")
			continue
		}
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '<' {
			if !strings.HasSuffix(line, ">") {
				return bad()
			}
			block = line[1 : len(line)-1]
			if !contains(inline, block) {
				return bad()
			}
			out.WriteString("<" + block + ">\n")
			continue
		}
		words := fields(line)
		if len(words) == 0 {
			return bad()
		}
		opt := strings.TrimPrefix(words[0], "--")
		args := words[1:]
		if !contains(allowed, opt) && !contains(files, opt) {
			return bad()
		}
		switch opt {
		case "auth-user-pass":
			meta.NeedsAuth = true
			args = nil
		case "auth-nocache", "verb", "mute", "mute-replay-warnings", "bind", "lport":
			continue
		case "dev", "dev-type":
			if len(args) != 1 || args[0] != "tun" {
				return bad()
			}
			if opt == "dev" {
				dev = true
			}
		case "remote":
			if len(args) < 1 || args[0] == "" || strings.ContainsAny(args[0], " \t/\\@") {
				return bad()
			}
			remote = true
		case "route", "route-ipv6":
			prefix, ok := route(opt, args)
			if !ok {
				return bad()
			}
			meta.Routes = append(meta.Routes, prefix)
			// Traffic selection is owned by the core, not by directives on disk.
			continue
		case "dhcp-option":
			if len(args) == 2 && (args[0] == "DOMAIN" || args[0] == "DOMAIN-SEARCH") && domainPattern.MatchString(args[1]) {
				meta.Domains = append(meta.Domains, strings.ToLower(strings.TrimSuffix(args[1], ".")))
			}
			if len(args) == 2 && (args[0] == "DNS" || args[0] == "DNS6") {
				ip, err := netip.ParseAddr(args[1])
				if err != nil || !validDNS(ip) {
					return bad()
				}
				meta.DNS = append(meta.DNS, ip)
			}
		}
		if contains(files, opt) {
			if read == nil || len(args) == 0 || len(args) > 1 && (opt != "tls-auth" || len(args) != 2) || !filepath.IsLocal(args[0]) || strings.Contains(args[0], "\\") {
				return bad()
			}
			secret, err := read(args[0])
			size += len(secret)
			if err != nil || len(secret) == 0 || len(secret) > 4<<20 || size > 32<<20 {
				return bad()
			}
			args[0] = fmt.Sprintf("credential-%d.bin", len(bundle.Files))
			bundle.Files[args[0]] = bytes.Clone(secret)
		}
		out.WriteString(opt)
		for _, arg := range args {
			if strings.ContainsAny(arg, "\\\"\r\n\x00") {
				return bad()
			}
			out.WriteString(" \"" + arg + "\"")
		}
		out.WriteByte('\n')
	}
	if block != "" || !remote {
		return bad()
	}
	if !dev {
		out.WriteString("dev tun\n")
	}
	bundle.Config = []byte(out.String())
	return bundle, meta, nil
}

func (b Bundle) normalized() (Bundle, Metadata, error) {
	return Parse(b.Config, func(path string) ([]byte, error) { return b.Files[path], nil })
}

// Accept both normalized, quoted legacy arguments and ordinary .ovpn files.
func fields(line string) []string {
	var result []string
	for {
		line = strings.TrimLeft(line, " \t")
		if line == "" || line[0] == '#' || line[0] == ';' {
			return result
		}
		if line[0] == '"' || line[0] == '\'' {
			i := strings.IndexByte(line[1:], line[0])
			if i < 0 {
				return nil
			}
			result = append(result, line[1:i+1])
			line = line[i+2:]
			if len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
				return nil
			}
		} else {
			i := strings.IndexAny(line, " \t")
			if i < 0 {
				return append(result, line)
			}
			result = append(result, line[:i])
			line = line[i:]
		}
	}
}

func route(opt string, args []string) (netip.Prefix, bool) {
	if len(args) == 0 {
		return netip.Prefix{}, false
	}
	if opt == "route-ipv6" {
		p, err := netip.ParsePrefix(args[0])
		return p.Masked(), err == nil && p.Addr().Is6() && p.Bits() > 0
	}
	ip, err := netip.ParseAddr(args[0])
	if err != nil || !ip.Is4() {
		return netip.Prefix{}, false
	}
	bits := 32
	if len(args) > 1 {
		mask := net.ParseIP(args[1]).To4()
		if mask == nil {
			return netip.Prefix{}, false
		}
		bits, _ = net.IPMask(mask).Size()
	}
	return netip.PrefixFrom(ip, bits).Masked(), bits > 0
}

func validDNS(ip netip.Addr) bool {
	return ip.Zone() == "" && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast()
}
