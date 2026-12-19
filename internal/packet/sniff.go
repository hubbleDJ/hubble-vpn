package packet

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"
)

// Capture a bounded first TLS record or HTTP header for route selection only.
// Return the exact bytes for replay, including on partial or malformed input.
func sniff(c net.Conn, port uint16) ([]byte, string) {
	_ = c.SetReadDeadline(time.Now().Add(450 * time.Millisecond))
	defer c.SetReadDeadline(time.Time{})
	b := make([]byte, 16389)
	if port == 443 {
		n, e := io.ReadFull(c, b[:5])
		if e != nil || b[0] != 22 || b[1] != 3 {
			return b[:n], ""
		}
		size := int(binary.BigEndian.Uint16(b[3:]))
		if size > len(b)-5 {
			return b[:5], ""
		}
		n, _ = io.ReadFull(c, b[5:5+size])
		return b[:5+n], sni(b[5 : 5+n])
	}
	size := 0
	for size < len(b) {
		n, e := c.Read(b[size:])
		size += n
		if e != nil || bytes.Contains(b[:size], []byte("\r\n\r\n")) {
			break
		}
	}
	for _, line := range strings.Split(string(b[:size]), "\r\n") {
		if line == "" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(k, "host") {
			host := strings.TrimSpace(v)
			if h, _, e := net.SplitHostPort(host); e == nil {
				host = h
			}
			return b[:size], host
		}
	}
	return b[:size], ""
}
func sni(b []byte) string {
	if len(b) < 39 || b[0] != 1 {
		return ""
	}
	b = b[38:]
	take := func(size int) []byte {
		if len(b) < size {
			return nil
		}
		n := int(b[0])
		if size == 2 {
			n = int(binary.BigEndian.Uint16(b))
		}
		b = b[size:]
		if len(b) < n {
			b = nil
			return nil
		}
		value := b[:n]
		b = b[n:]
		return value
	}
	if take(1) == nil || take(2) == nil || take(1) == nil {
		return ""
	}
	b = take(2)
	for len(b) >= 4 {
		kind := binary.BigEndian.Uint16(b)
		b = b[2:]
		value := take(2)
		if kind != 0 {
			continue
		}
		if len(value) < 5 || value[2] != 0 {
			return ""
		}
		n := int(binary.BigEndian.Uint16(value[3:]))
		if n > len(value)-5 {
			return ""
		}
		return string(value[5 : 5+n])
	}
	return ""
}
