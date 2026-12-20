// Disposable VLESS fixture for the Android emulator. All outbound connections
// are redirected locally. The only external destination is the app's TLS probe.
package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	xcore "github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/json"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
)

type object = map[string]any

func check(err error) {
	if err != nil {
		panic("VLESS test fixture setup failed")
	}
}
func serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	first := make([]byte, 1)
	if _, err := io.ReadFull(c, first); err != nil {
		return
	}
	if first[0] != 22 {
		c.Write([]byte("vless\n"))
		return
	}
	remote, err := net.DialTimeout("tcp", "www.gstatic.com:443", 5*time.Second)
	if err != nil {
		return
	}
	defer remote.Close()
	remote.SetDeadline(time.Now().Add(15 * time.Second))
	remote.Write(first)
	go io.Copy(remote, c)
	io.Copy(c, remote)
}

func main() {
	mixed := len(os.Args) == 3 && os.Args[2] == "--mixed"
	if len(os.Args) != 2 && !mixed {
		panic("expected a new private temporary file path")
	}
	local, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	defer local.Close()
	packets, err := net.ListenPacket("udp4", local.Addr().String())
	check(err)
	defer packets.Close()
	go func() {
		for {
			c, err := local.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	go func() {
		b := make([]byte, 1024)
		for {
			n, addr, err := packets.ReadFrom(b)
			if err != nil {
				return
			}
			if string(b[:n]) == "hi\n" {
				packets.WriteTo([]byte("vless\n"), addr)
			}
		}
	}()
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	id := fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	config, err := json.Marshal(object{"log": object{"loglevel": "none"}, "inbounds": []object{{
		"listen": "127.0.0.1", "port": port, "protocol": "vless", "settings": object{"clients": []object{{"id": id}}, "decryption": "none"},
	}}, "outbounds": []object{{"protocol": "freedom", "settings": object{"redirect": local.Addr().String()}}}})
	check(err)
	instance, err := xcore.StartInstance("json", config)
	check(err)
	defer instance.Close()
	f, err := os.OpenFile(os.Args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	check(err)
	defer os.Remove(os.Args[1])
	_, err = fmt.Fprintf(f, "vless://%s@10.0.2.2:%d?type=tcp&encryption=none#VLESS Lab\n", id, port)
	check(err)
	if mixed {
		// Trojan uses the same socket. TUIC uses a reserved name. Only VLESS can
		// produce the fixture's egress marker. Do not log the source.
		_, err = fmt.Fprintf(f, "trojan://%s@10.0.2.2:%d#B\ntuic://%s:%s@fixture.invalid:%d#C\nunknown://ignored\n", rand.Text(), port, id, rand.Text(), port)
		check(err)
	}
	check(f.Close())
	fmt.Println("VLESS fixture ready")
	wait := make(chan os.Signal, 1)
	signal.Notify(wait, os.Interrupt, syscall.SIGTERM)
	<-wait
}
