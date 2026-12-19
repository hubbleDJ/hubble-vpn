package proxy

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
)

type association struct {
	net.Conn
	control net.Conn
	header  []byte
	once    sync.Once
}

// Only the private authenticated Xray SOCKS peer may allocate a UDP port.
// Never follow an address in its reply off the loopback interface.
func associateUDP(control net.Conn, req []byte) (net.Conn, error) {
	if _, err := control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return nil, err
	}
	var reply [10]byte
	if _, e := io.ReadFull(control, reply[:]); e != nil || reply[0] != 5 || reply[1] != 0 || reply[2] != 0 || reply[3] != 1 {
		return nil, errHandshake
	}
	ip := net.IP(reply[4:8])
	port := int(binary.BigEndian.Uint16(reply[8:]))
	if !ip.IsLoopback() && !ip.IsUnspecified() || port == 0 {
		return nil, errHandshake
	}
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return nil, err
	}
	clear(req[:3])
	a := &association{Conn: c, control: control, header: req}
	go func() { _, _ = io.Copy(io.Discard, control); _ = a.Close() }()
	return a, nil
}
func (a *association) Close() error {
	a.once.Do(func() { _ = a.control.Close(); _ = a.Conn.Close() })
	return nil
}
func (a *association) Write(b []byte) (int, error) {
	payload := make([]byte, len(a.header)+len(b))
	copy(payload, a.header)
	copy(payload[len(a.header):], b)
	if _, err := a.Conn.Write(payload); err != nil {
		return 0, err
	}
	return len(b), nil
}

var packetBuf = sync.Pool{New: func() any { return new([65535]byte) }}

func (a *association) Read(b []byte) (int, error) {
	raw := packetBuf.Get().(*[65535]byte)
	defer packetBuf.Put(raw)
	n, e := a.Conn.Read(raw[:])
	if e != nil {
		return 0, e
	}
	if n < 5 || raw[0] != 0 || raw[1] != 0 || raw[2] != 0 {
		return 0, errHandshake
	}
	offset := 0
	switch raw[3] {
	case 1:
		offset = 10
	case 4:
		offset = 22
	case 3:
		offset = 7 + int(raw[4])
	default:
		return 0, errHandshake
	}
	if n < offset {
		return 0, errHandshake
	}
	return copy(b, raw[offset:n]), nil
}
