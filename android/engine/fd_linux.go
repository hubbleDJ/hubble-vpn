package main

import (
	"golang.org/x/sys/unix"
	"hvpn/core"
	"net"
	"os"
	"time"
)

func receive(name string) (tun, error) {
	fail := func() (tun, error) { return tun{}, core.ErrBinding }
	c, err := net.DialTimeout("unix", "@"+name, 4*time.Second)
	if err != nil {
		return fail()
	}
	defer c.Close()
	socket := c.(*net.UnixConn)
	raw, e := socket.SyscallConn()
	if e != nil {
		return fail()
	}
	trusted := false
	raw.Control(func(fd uintptr) {
		cred, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		trusted = e == nil && int(cred.Uid) == os.Getuid()
	})
	if !trusted {
		return fail()
	}
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	oob := make([]byte, unix.CmsgSpace(4))
	_, n, _, _, err := socket.ReadMsgUnix(make([]byte, 1), oob)
	if err != nil {
		return fail()
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:n])
	if err != nil || len(msgs) != 1 {
		return fail()
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		return fail()
	}
	fd := fds[0]
	unix.CloseOnExec(fd)
	if unix.SetNonblock(fd, true) != nil {
		unix.Close(fd)
		return fail()
	}
	return tun{os.NewFile(uintptr(fd), "tun")}, nil
}
