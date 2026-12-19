package packet

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"hvpn/core"
)

func portString(port uint16) string { return strconv.Itoa(int(port)) }

// Only names routed to a tunnel receive virtual addresses. General queries
// keep the current network's answers, including their original IP/CIDR rules.
// Aliases cannot be reassigned to another domain during a session.
type table struct {
	sync.Mutex
	byName map[string]uint32
	byID   map[uint32]string
	next   uint32
}

var v4 = netip.MustParsePrefix("198.18.0.0/15")
var v6 = netip.MustParsePrefix("fd48:7670:6e00:ffff::/96")

func (t *table) assign(name string, ipv6 bool) (netip.Addr, bool) {
	t.Lock()
	defer t.Unlock()
	if t.byName == nil {
		t.byName = make(map[string]uint32)
		t.byID = make(map[uint32]string)
		var seed [2]byte
		rand.Read(seed[:])
		t.next = uint32(binary.BigEndian.Uint16(seed[:]))
	}
	id, ok := t.byName[name]
	if !ok {
		if len(t.byID) >= 130816 {
			return netip.Addr{}, false
		}
		id = 256 + t.next%130816
		t.next++
		t.byName[name] = id
		t.byID[id] = name
	}
	if ipv6 {
		addr := v6.Addr().As16()
		binary.BigEndian.PutUint32(addr[12:], id)
		return netip.AddrFrom16(addr), true
	}
	b := v4.Addr().As4()
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])+id)
	return netip.AddrFrom4(b), true
}
func (t *table) lookup(ip netip.Addr) (string, bool) {
	if !v4.Contains(ip) && !v6.Contains(ip) {
		return "", false
	}
	b := ip.As16()
	id := binary.BigEndian.Uint32(b[12:])
	if ip.Is4() {
		id &= 0x1ffff
	}
	t.Lock()
	defer t.Unlock()
	return t.byID[id], true
}

func (s *Stack) resolve(c net.Conn, network string) {
	if network == "tcp" {
		c = Framed{c}
	}
	buf := make([]byte, 65535)
	for {
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		result := s.answer(network, buf[:n])
		if len(result) > 0 {
			if _, err = c.Write(result); err != nil {
				return
			}
		}
	}
}
func (s *Stack) answer(network string, request []byte) []byte {
	var m dnsmessage.Message
	if m.Unpack(request) != nil || m.Response || m.OpCode != 0 || len(m.Questions) != 1 {
		return nil
	}
	q := m.Questions[0]
	host := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	response := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RecursionDesired: m.RecursionDesired, RecursionAvailable: true}, Questions: m.Questions}
	decision, err := s.Router.Route(host)
	switch {
	case err != nil || q.Class != dnsmessage.ClassINET:
		response.RCode = dnsmessage.RCodeRefused
	case decision.Action == core.Block:
		response.RCode = dnsmessage.RCodeNameError
	case q.Type == dnsmessage.TypeAAAA && s.Mode == "ipv4" || q.Type == dnsmessage.TypeA && s.Mode == "ipv6":
		// NODATA for the filtered family.
	case decision.Action == core.Via && (q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeAAAA):
		ip, ok := s.names.assign(host, q.Type == dnsmessage.TypeAAAA)
		if !ok {
			response.RCode = dnsmessage.RCodeServerFailure
			break
		}
		r := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 10}}
		if ip.Is4() {
			r.Body = &dnsmessage.AResource{A: ip.As4()}
		} else {
			r.Body = &dnsmessage.AAAAResource{AAAA: ip.As16()}
		}
		response.Answers = []dnsmessage.Resource{r}
	case decision.Action == core.Via, (q.Type == 65 || q.Type == 64) && (s.Mode == "ipv4" || s.Mode == "ipv6"):
		// Do not hand out HTTPS/SVCB hints bypassing a virtual address or family filter.
	default:
		ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
		defer cancel()
		raw, e := s.Query(ctx, network, request)
		var check dnsmessage.Parser
		h, err := check.Start(raw)
		if e == nil && err == nil && h.Response && h.ID == m.ID {
			if rq, e := check.Question(); e == nil && rq == q {
				return raw
			}
		}
		response.RCode = dnsmessage.RCodeServerFailure
	}
	b, _ := response.Pack()
	return b
}
