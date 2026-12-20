package proxy

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestAssociateLoopback(t *testing.T) {
	testAssociation(t, false)
}

type labRelay string

func (r labRelay) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(address)
	if host != "192.0.2.11" || network != "udp" {
		return nil, errHandshake
	}
	return (&net.Dialer{}).DialContext(ctx, network, string(r))
}
func TestRemoteUDP(t *testing.T) {
	testAssociation(t, true)
}
func testAssociation(t *testing.T, remote bool) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	a, b := net.Pipe()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(2 * time.Second))
	go func() {
		var request [10]byte
		if _, e := io.ReadFull(b, request[:]); e != nil || request[1] != 3 {
			return
		}
		reply := binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 127, 0, 0, 1}, uint16(server.LocalAddr().(*net.UDPAddr).Port))
		if remote {
			copy(reply[4:8], []byte{192, 0, 2, 11})
		}
		_, _ = b.Write(reply)
	}()
	req := []byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 53}
	var c net.Conn
	if remote {
		c, err = remoteUDP(t.Context(), labSocket{a}, req, labRelay(server.LocalAddr().String()))
	} else {
		c, err = associateUDP(a, req)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = server.SetDeadline(time.Now().Add(2 * time.Second))
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, e := c.Write([]byte("test")); e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, 128)
	n, addr, e := server.ReadFromUDP(buf)
	if e != nil || n != 14 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 || buf[3] != 1 || buf[9] != 53 {
		t.Fatal("SOCKS datagram header", e)
	}
	_, _ = server.WriteToUDP(buf[:n], addr)
	n, e = c.Read(buf)
	if e != nil || string(buf[:n]) != "test" {
		t.Fatal(e)
	}
}
