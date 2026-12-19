package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"

	"hvpn/drivers/custom"
	"hvpn/drivers/openvpn"
)

var invalidVPN = errors.New("Проверь файл OpenVPN. Нужен один .ovpn с сертификатами внутри или ZIP с его файлами.")
var invalidPeer = errors.New("Проверь адрес сервера, порт, пользователя и отпечаток ключа SSH.")
var loginPattern = regexp.MustCompile("^[A-Za-z0-9_.-]{1,64}$")

// Only explicit local inputs and the authenticated transfer decoder can select
// these formats. A subscription cannot opt itself into a direct or local route.
func localSource(format, raw string) ([]descriptor, error) {
	switch format {
	case "":
		return parse(raw)
	case "openvpn":
		var files map[string][]byte
		if json.Unmarshal([]byte(raw), &files) != nil || len(files) > 101 {
			return nil, invalidVPN
		}
		return parseBundle(files, "profile.ovpn")
	case "ssh", "bypass":
		var p custom.Profile
		if json.Unmarshal([]byte(raw), &p) != nil || p.Kind != format || (format == custom.SSH && (!loginPattern.MatchString(p.User) || len(p.Host) > 253)) {
			return nil, invalidPeer
		}
		n, err := p.Node()
		if err != nil {
			return nil, invalidPeer
		}
		protocol := "SSH"
		if format == custom.Bypass {
			protocol = "Напрямую"
		}
		return []descriptor{{ID: n.ID, Protocol: protocol, Name: protocol, home: &p, Parameters: publicInfo(&p)}}, nil
	}
	return nil, unsupported
}
func publicInfo(p *custom.Profile) map[string]string {
	if p.Kind == custom.Bypass {
		return nil
	}
	return map[string]string{"Публичный ключ": p.PublicKey()}
}

func parseBundle(files map[string][]byte, name string) ([]descriptor, error) {
	b, m, err := openvpn.Parse(files[name], func(ref string) ([]byte, error) {
		return files[path.Join(path.Dir(name), ref)], nil
	})
	if err != nil {
		return nil, invalidVPN
	}
	sum := sha256.Sum256([]byte(compact(b)))
	n := descriptor{ID: hex.EncodeToString(sum[:16]), Name: "OpenVPN", Protocol: "OpenVPN", vpn: &b, NeedsAuth: m.NeedsAuth}
	for _, r := range m.Routes {
		n.Routes = append(n.Routes, "ip_cidr:"+r.String())
	}
	for _, domain := range m.Domains {
		n.Routes = append(n.Routes, "domain_suffix:"+domain)
	}
	return []descriptor{n}, nil
}
func bundleRaw(b *openvpn.Bundle) string {
	files := map[string][]byte{"profile.ovpn": b.Config}
	for name, body := range b.Files {
		files[name] = body
	}
	return compact(files)
}
func readVPNFile(data []byte) ([]descriptor, error) {
	if len(data) > 4<<20 {
		return nil, invalidVPN
	}
	if !bytes.HasPrefix(data, []byte("PK")) {
		return parseBundle(map[string][]byte{"profile.ovpn": data}, "profile.ovpn")
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) > 200 {
		return nil, invalidVPN
	}
	files := map[string][]byte{}
	name := ""
	left := int64(4 << 20)
	for _, f := range z.File {
		if f.FileInfo().IsDir() || strings.HasPrefix(f.Name, "__MACOSX/") {
			continue
		}
		if !f.Mode().IsRegular() || path.Clean(f.Name) != f.Name || path.IsAbs(f.Name) || strings.HasPrefix(f.Name, "../") || files[f.Name] != nil || f.UncompressedSize64 > uint64(left) {
			return nil, invalidVPN
		}
		r, e := f.Open()
		if e != nil {
			return nil, invalidVPN
		}
		body, e := io.ReadAll(io.LimitReader(r, left+1))
		r.Close()
		left -= int64(len(body))
		if e != nil || left < 0 {
			return nil, invalidVPN
		}
		files[f.Name] = body
		if strings.HasSuffix(strings.ToLower(f.Name), ".ovpn") {
			if name != "" {
				return nil, invalidVPN
			}
			name = f.Name
		}
	}
	if name == "" {
		return nil, invalidVPN
	}
	return parseBundle(files, name)
}

func peerRow(p object, n descriptor) object {
	row := mobileServer(obj(p, "hvpnAndroidPeer"), n)
	row["parameters"] = publicInfo(n.home)
	return row
}
func localConfig(a *archive, p, c object) (object, error) {
	kind := text(p, "type")
	raw := ""
	switch kind {
	case "ssh", "bypass":
		h := custom.Profile{Kind: kind}
		if kind == "ssh" {
			if json.Unmarshal([]byte(compact(p["custom"])), &h.Settings) != nil {
				return nil, badArchive
			}
			h.Seed, _ = base64.StdEncoding.DecodeString(a.Keys[text(p, "id")])
			h.All = false // Routing belongs to the binding, not to the shared key.
		}
		raw = compact(h)
	case "openvpn":
		raw = compact(a.Bundles[text(c, "id")]["files"])
	}
	entries, err := localSource(kind, raw)
	if err != nil {
		return nil, err
	}
	node := entries[0]
	row := mobileServer(obj(c, "hvpnAndroidPeer"), node)
	row["parameters"] = node.Parameters
	if node.Parameters == nil {
		row["parameters"] = object{}
	}
	row["needsAuth"] = node.NeedsAuth
	source := object{"id": fresh("config"), "name": label(c, node.Name), "raw": raw, "format": kind, "pushed": flag(a.Bundles[text(c, "id")], "pushed"), "enabled": enabled(c), "servers": []object{row}}
	if kind == "openvpn" {
		routes, err := readFileRoutes(a.Bundles[text(c, "id")], node.Routes)
		if err != nil {
			return nil, err
		}
		if len(routes) > 0 {
			source["fileRoutes"] = routes
		}
	}
	return source, nil
}
