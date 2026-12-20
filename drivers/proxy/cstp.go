package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"hvpn/core"
)

// A narrow XML login contract: no opaque state, redirects, posture checks,
// challenge responses, DTLS or downloaded policy. Never replay credentials.
type gatewayReply struct {
	XMLName xml.Name  `xml:"config-auth"`
	Type    string    `xml:"type,attr"`
	Opaque  *struct{} `xml:"opaque"`
	Token   string    `xml:"session-token"`
	Forms   []struct {
		Action string `xml:"action,attr"`
		Fields []struct {
			Type string `xml:"type,attr"`
			Name string `xml:"name,attr"`
		} `xml:"input"`
		Other []struct{} `xml:",any"`
	} `xml:"auth>form"`
}

func (r gatewayReply) simple() bool {
	if r.Type != "auth-request" || r.Opaque != nil || len(r.Forms) != 1 {
		return false
	}
	f := r.Forms[0]
	if len(f.Other) != 0 || len(f.Fields) != 2 || f.Action != "" && f.Action != "/" {
		return false
	}
	var user, pass bool
	for _, v := range f.Fields {
		user = user || v.Name == "username" && v.Type == "text"
		pass = pass || v.Name == "password" && v.Type == "password"
	}
	return user && pass
}
func gatewayXML(c net.Conn, reader *bufio.Reader, host, kind, body string) (gatewayReply, error) {
	var result gatewayReply
	data := "<config-auth client=\"vpn\" type=\"" + kind + "\"><version who=\"vpn\">1.0</version><device-id>linux-64</device-id>" + body + "</config-auth>"
	req, err := http.NewRequest(http.MethodPost, "https://"+host+"/", strings.NewReader(data))
	if err != nil {
		return result, core.ErrConfig
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Transcend-Version", "1")
	req.Header.Set("X-Aggregate-Auth", "1")
	req.Header.Set("User-Agent", "Hubble VPN")
	if req.Write(c) != nil {
		return result, core.ErrOpen
	}
	resp, err := http.ReadResponse(reader, req)
	if err != nil || resp.StatusCode != 200 || resp.Close {
		return result, core.ErrAuth
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(raw) > 65536 || xml.Unmarshal(raw, &result) != nil {
		return result, core.ErrAuth
	}
	resp.Body.Close()
	return result, nil
}

// The login is explicitly confirmed for one authority. A source or archive
// cannot redirect an outstanding prompt to another gateway.
func OpenCSTP(ctx context.Context, r Remote, d core.Dialer, roots *x509.CertPool, user, password string) (core.Session, error) {
	if r.Protocol != "cstp" || !r.valid() || d == nil {
		return nil, core.ErrConfig
	}
	host := r.Settings.endpoint()
	if !strings.HasSuffix(user, "@"+host) || password == "" || len(password) > 512 {
		return nil, core.ErrAuth
	}
	user = strings.TrimSuffix(user, "@"+host)
	if user == "" || len(user) > 128 {
		return nil, core.ErrAuth
	}
	raw, err := (&RemoteSession{uplink: d}).dialPeer(ctx, "tcp", r.Settings)
	if err != nil {
		return nil, core.ErrOpen
	}
	handed := false
	defer func() {
		if !handed {
			raw.Close()
		}
	}()
	peer, _, err := net.SplitHostPort(raw.RemoteAddr().String())
	if err != nil || net.ParseIP(peer) == nil || !public(peer) {
		return nil, core.ErrBinding
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	if end, ok := ctx.Deadline(); ok {
		raw.SetDeadline(end)
	}
	c := tls.Client(raw, &tls.Config{ServerName: r.Settings.Address, RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if c.HandshakeContext(ctx) != nil {
		return nil, core.ErrTLS
	}
	limit := &io.LimitedReader{R: c, N: 256 << 10}
	rd := bufio.NewReader(limit)
	start, err := gatewayXML(c, rd, host, "init", "<group-access>https://"+host+"/</group-access>")
	if err != nil {
		return nil, err
	}
	if !start.simple() {
		return nil, core.ErrAuth
	}
	var form bytes.Buffer
	form.WriteString("<auth><username>")
	xml.EscapeText(&form, []byte(user))
	form.WriteString("</username><password>")
	xml.EscapeText(&form, []byte(password))
	form.WriteString("</password></auth>")
	end, err := gatewayXML(c, rd, host, "auth-reply", form.String())
	if err != nil || end.Type != "complete" || end.Token == "" || len(end.Token) > 4096 {
		return nil, core.ErrAuth
	}
	cookie := &http.Cookie{Name: "webvpn", Value: end.Token}
	if cookie.Valid() != nil {
		return nil, core.ErrAuth
	}
	headers := "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Hubble VPN\r\nCookie: " + cookie.String() + "\r\nX-CSTP-Version: 1\r\nX-CSTP-Hostname: Hubble\r\nX-CSTP-MTU: 1280\r\nX-CSTP-Address-Type: IPv4\r\n\r\n"
	if _, err = io.WriteString(c, headers); err != nil {
		return nil, core.ErrOpen
	}
	resp, err := http.ReadResponse(rd, &http.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != 200 || resp.Header.Get("X-CSTP-Content-Encoding") != "" {
		return nil, core.ErrOpen
	}
	mtu, err := strconv.Atoi(resp.Header.Get("X-CSTP-Mtu"))
	if err != nil || mtu < 576 || mtu > 9000 {
		return nil, core.ErrConfig
	}
	ip, err := netip.ParseAddr(resp.Header.Get("X-CSTP-Address"))
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
		return nil, core.ErrConfig
	}
	var dns []netip.Addr
	for _, value := range resp.Header.Values("X-CSTP-Dns") {
		if a, e := netip.ParseAddr(value); e == nil && a.Is4() && !a.IsUnspecified() && !a.IsMulticast() {
			dns = append(dns, a)
		}
	}
	if len(dns) == 0 {
		return nil, core.ErrConfig
	}
	if !stop() || ctx.Err() != nil {
		return nil, core.ErrOpen
	}
	limit.N = 1 << 62
	raw.SetDeadline(time.Time{})
	dev, stack, err := netstack.CreateNetTUN([]netip.Addr{ip}, dns, mtu)
	if err != nil {
		return nil, core.ErrBinding
	}
	s := &cstpSession{stack: stack, dev: dev, conn: c, done: make(chan struct{})}
	handed = true
	go s.receive(rd, mtu)
	go s.send()
	return s, nil
}

type cstpSession struct {
	stack *netstack.Net
	dev   tun.Device
	conn  net.Conn
	done  chan struct{}
	once  sync.Once
	mu    sync.Mutex
}

func (s *cstpSession) Done() <-chan struct{} { return s.done }
func (s *cstpSession) Close() error {
	s.once.Do(func() { close(s.done); s.conn.Close(); s.dev.Close() })
	return nil
}
func (s *cstpSession) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "udp":
		network += "4"
	case "tcp4", "udp4":
	default:
		return nil, core.ErrNetwork
	}
	select {
	case <-s.done:
		return nil, core.ErrClosed
	default:
	}
	return s.stack.DialContext(ctx, network, addr)
}
func (s *cstpSession) packet(kind byte, b []byte) error {
	frame := append([]byte{'S', 'T', 'F', 1, byte(len(b) >> 8), byte(len(b)), kind, 0}, b...)
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.conn.Write(frame)
	return err
}
func (s *cstpSession) send() {
	defer s.Close()
	buf := [][]byte{make([]byte, 65535)}
	sizes := []int{0}
	for {
		if n, err := s.dev.Read(buf, sizes, 0); err != nil || n != 1 || s.packet(0, buf[0][:sizes[0]]) != nil {
			return
		}
	}
}
func (s *cstpSession) receive(rd io.Reader, mtu int) {
	defer s.Close()
	var h [8]byte
	for {
		if _, err := io.ReadFull(rd, h[:]); err != nil || string(h[:4]) != "STF\x01" || h[7] != 0 {
			return
		}
		n := int(binary.BigEndian.Uint16(h[4:]))
		if n > mtu {
			return
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(rd, b); err != nil {
			return
		}
		switch h[6] {
		case 0:
			if n < 20 || b[0]>>4 != 4 {
				return
			}
			if _, err := s.dev.Write([][]byte{b}, 0); err != nil {
				return
			}
		case 3:
			if s.packet(4, b) != nil {
				return
			}
		case 4, 7:
		default:
			return
		}
	}
}
