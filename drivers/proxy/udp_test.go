package proxy

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestAssociateLoopback(t *testing.T) {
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
		_, _ = b.Write(reply)
	}()
	c, err := associateUDP(a, []byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 53})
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
