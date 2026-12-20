package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"

	"strconv"
	"strings"

	"hvpn/drivers/custom"
	"hvpn/drivers/openvpn"
	"hvpn/internal/links"
)

var unsupported = links.Unsupported
var unsafeConfig = links.Unsafe

type descriptor struct {
	Family, Transport  string
	ID, Name, Protocol string
	Parameters         map[string]string
	outbound           json.RawMessage
	extra              []json.RawMessage
	PreviousID         string `json:",omitempty"`
	home               *custom.Profile
	vpn                *openvpn.Bundle
	NeedsAuth          bool     `json:",omitempty"`
	Routes             []string `json:",omitempty"`
}
type object = map[string]any

func parse(raw string) ([]descriptor, error) { return parseReport(raw, nil) }
func parseReport(raw string, report *links.Report) ([]descriptor, error) {
	if strings.HasPrefix(strings.TrimSpace(raw), "[Interface]") || strings.Contains(raw, "\n[Interface]") {
		n, err := wireguard(raw)
		if err != nil {
			return nil, err
		}
		return []descriptor{n}, nil
	}
	items, r, err := links.Parse(raw)
	if report != nil {
		*report = r
	}
	if err != nil {
		return nil, err
	}
	ans := make([]descriptor, 0, len(items))
	for _, i := range items {
		ans = append(ans, descriptor{NeedsAuth: i.Family == "cstp", Family: i.Family, Transport: i.Transport, ID: i.ID, PreviousID: i.PreviousID, Name: i.Name, Protocol: i.Protocol, Parameters: i.Parameters, outbound: i.Outbound, extra: i.Extra})
	}
	return ans, nil
}
func wireguard(raw string) (descriptor, error) {
	var d descriptor
	invalid := errors.New("Нужен WireGuard с одним Peer, IP, DNS и AllowedIPs. Проверь ключи и Endpoint.")
	awg := map[string]string{}
	section := ""
	fields := map[string]string{}
	seen := map[string]bool{}
	for _, s := range strings.Split(raw, "\n") {
		s = strings.TrimSpace(strings.SplitN(s, "#", 2)[0])
		if s == "" {
			continue
		}
		if s == "[Interface]" || s == "[Peer]" {
			if seen[s] {
				return d, invalid
			}
			seen[s] = true
			section = s
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		k = strings.TrimSpace(k)
		if !ok || fields[k] != "" {
			return d, invalid
		}
		if section == "[Interface]" && custom.AWGField(k) {
			key := strings.ToLower(k)
			if _, found := awg[key]; found {
				return d, invalid
			}
			awg[key] = strings.TrimSpace(v)
			continue
		}
		switch section + k {
		case "[Interface]Address", "[Interface]PrivateKey", "[Interface]DNS", "[Interface]MTU", "[Interface]ListenPort",
			"[Peer]PublicKey", "[Peer]Endpoint", "[Peer]AllowedIPs", "[Peer]PersistentKeepalive", "[Peer]PresharedKey":
		default:
			return d, invalid
		}
		fields[k] = strings.TrimSpace(v)
	}
	host, port, e := net.SplitHostPort(fields["Endpoint"])
	if e != nil {
		return d, invalid
	}
	p, _ := strconv.Atoi(port)
	var ip, dns string
	var addresses, resolvers []netip.Addr
	for _, a := range strings.Split(fields["Address"], ",") {
		addr, e := netip.ParseAddr(strings.SplitN(strings.TrimSpace(a), "/", 2)[0])
		if e != nil {
			return d, invalid
		}
		addresses = append(addresses, addr)
		if ip == "" {
			ip = addr.String()
		}
	}
	for _, a := range strings.Split(fields["DNS"], ",") {
		addr, e := netip.ParseAddr(strings.TrimSpace(a))
		if e != nil {
			return d, invalid
		}
		resolvers = append(resolvers, addr)
		if dns == "" {
			dns = addr.String()
		}
	}
	var allowed []netip.Prefix
	for _, a := range strings.Split(fields["AllowedIPs"], ",") {
		prefix, e := netip.ParsePrefix(strings.TrimSpace(a))
		if e != nil {
			return d, invalid
		}
		allowed = append(allowed, prefix.Masked())
	}
	if len(allowed) == 0 {
		return d, invalid
	}
	seed, e := base64.StdEncoding.DecodeString(fields["PrivateKey"])
	if e != nil {
		return d, invalid
	}
	profile := custom.Profile{Kind: custom.Home, AllowedIPs: allowed, Seed: seed, Settings: custom.Settings{Host: host, Port: p, IP: ip, DNS: dns, Key: fields["PublicKey"]}}
	profile.AWG = awg
	if len(addresses) > 1 {
		profile.Addresses = addresses
	}
	if len(resolvers) > 1 {
		profile.DNSList = resolvers
	}
	if value, ok := fields["MTU"]; ok {
		mtu, err := strconv.Atoi(value)
		if err != nil || mtu == 0 {
			return d, invalid
		}
		profile.MTU = mtu
	}
	if value, ok := fields["PersistentKeepalive"]; ok {
		keepalive, err := strconv.Atoi(value)
		if err != nil {
			return d, invalid
		}
		profile.Keepalive = &keepalive
	}
	if _, e := profile.Node(); e != nil {
		return d, invalid
	}
	if fields["PresharedKey"] != "" {
		key, e := base64.StdEncoding.DecodeString(fields["PresharedKey"])
		if e != nil || len(key) != 32 {
			return d, invalid
		}
		profile.PresharedKey = key
	}
	sum := sha256.Sum256([]byte(raw))
	d.ID = hex.EncodeToString(sum[:16])
	_, d.Family, e = profile.AWGConfig()
	if e != nil {
		return d, invalid
	}
	d.Name = "WireGuard"
	if d.Family != "wireguard" {
		d.Name = map[string]string{"awg1": "AmneziaWG 1.0", "awg15": "AmneziaWG 1.5", "awg2": "AmneziaWG 2.0"}[d.Family]
		d.Transport = d.Name
	}
	d.Protocol = "WireGuard"
	d.home = &profile
	d.Parameters = publicInfo(&profile)
	return d, nil
}
