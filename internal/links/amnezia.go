package links

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"
)

// WireGuardLink unwraps only a complete single-peer client file. The platform
// still validates every directive. Never materialize credentials for a parent
// server, run commands or request another resource named in the envelope.
func WireGuardLink(link string) (string, error) {
	const limit = 256 << 10
	payload, ok := strings.CutPrefix(strings.TrimSpace(link), "vpn://")
	if !ok || len(payload) > limit || strings.ContainsAny(payload, "\n\r") {
		return "", Unsafe
	}
	b := decodeBase64(payload)
	if len(b) < 4 {
		return "", Unsafe
	}
	// A Qt qCompress frame is a big-endian length and a zlib stream.
	if b[0] == 0 {
		size := binary.BigEndian.Uint32(b)
		if size == 0 || size > limit {
			return "", Unsafe
		}
		src := bytes.NewReader(b[4:])
		z, err := zlib.NewReader(src)
		if err != nil {
			return "", Unsafe
		}
		b, err = io.ReadAll(io.LimitReader(z, int64(size)+1))
		z.Close()
		if err != nil || len(b) != int(size) || src.Len() != 0 {
			return "", Unsafe
		}
	}
	if !utf8.Valid(b) {
		return "", Unsafe
	}
	cfg := strings.TrimSpace(string(b))
	if strings.HasPrefix(cfg, "{") {
		var root object
		if json.Unmarshal(b, &root) != nil || !bounded(root, 0) {
			return "", Unsafe
		}
		containers, _ := root["containers"].([]any)
		if len(containers) != 1 {
			return "", Unsafe
		}
		item, _ := containers[0].(object)
		name := text(item, "container")
		if def := text(root, "defaultContainer"); def != "" && def != name {
			return "", Unsafe
		}
		var field string
		switch name {
		case "amnezia-wireguard":
			field = "wireguard"
		case "amnezia-awg", "amnezia-awg2":
			field = "awg"
		default:
			return "", Unsupported
		}
		info := obj(item, field)
		var last object
		if json.Unmarshal([]byte(text(info, "last_config")), &last) != nil || !bounded(last, 0) {
			return "", Unsafe
		}
		cfg = strings.TrimSpace(text(last, "config"))
		// Some formats carry extensions outside the text. Require identical
		// values or reject the variant, especially 3.1 header protection.
		if field == "awg" {
			values := map[string]string{}
			for _, line := range strings.Split(cfg, "\n") {
				k, v, ok := strings.Cut(line, "=")
				if ok {
					values[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
			if values["Jc"] == "" || name == "amnezia-awg2" && values["S3"] == "" {
				return "", Unsafe
			}
			for _, row := range []object{info, last} {
				for _, k := range []string{"Jc", "Jmin", "Jmax", "H1", "H2", "H3", "H4", "S1", "S2", "S3", "S4", "I1", "I2", "I3", "I4", "I5", "HeaderProtectionKey", "header_protection_key"} {
					if v, ok := row[k]; ok {
						raw, ok := v.(string)
						if !ok {
							raw = compact(v)
						}
						if raw != "" && raw != values[k] {
							return "", Unsafe
						}
					}
				}
			}
		}
	}
	if len(cfg) > 65536 || !strings.HasPrefix(cfg, "[Interface]") || strings.Count(cfg, "[Peer]") != 1 || strings.ContainsAny(cfg, "\x00{}") {
		return "", Unsafe
	}
	return cfg, nil
}
