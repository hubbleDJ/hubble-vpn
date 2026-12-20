package desktop

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"hvpn/core"
	"hvpn/internal/packet"
)

// The privileged side allocates one utun. It never accepts an
// interface, route, command or resolver address supplied by the worker.
func (b *broker) capture(ctx context.Context, c *net.UnixConn) {
	if !b.capturing.CompareAndSwap(false, true) {
		writeFailure(c, errConflict)
		return
	}
	defer b.capturing.Store(false)
	setup, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	_ = c.SetDeadline(time.Now().Add(12 * time.Second))
	routes, err := readRoutes()
	if err != nil {
		writeFailure(c, err)
		return
	}
	plan, err := routes.plan()
	if err != nil {
		writeFailure(c, err)
		return
	}
	u, err := inspectNetwork(setup, command, routes)
	if err != nil {
		writeFailure(c, err)
		return
	}
	nic, err := net.InterfaceByName(u.Name)
	if err != nil {
		writeFailure(c, errUplink)
		return
	}
	u.Index = nic.Index
	dev, err := newDevice()
	if err != nil {
		writeFailure(c, err)
		return
	}
	// All new routes are interface routes. Closing the last descriptor destroys
	// the interface and its routes, including on partial setup and process exit.
	defer dev.Close()
	u.Capture = dev.Name()
	if configureDevice(setup, command, u.Capture) != nil {
		writeFailure(c, core.ErrBinding)
		return
	}
	if _, e := c.Write([]byte{ready}); e != nil || readReady(c) != nil {
		return
	}
	if sendFD(c, dev) != nil || json.NewEncoder(c).Encode(u) != nil || readReady(c) != nil {
		return
	}
	if !u.valid() {
		writeFailure(c, errUplink)
		return
	}
	if err = installRoutes(setup, command, u.Capture, plan); err != nil {
		writeFailure(c, err)
		return
	}
	if err = verifyRoutes(setup, command, u, plan); err != nil {
		writeFailure(c, err)
		return
	}
	release, err := temporaryDNS(setup)
	if err != nil {
		writeFailure(c, err)
		return
	}
	defer release()
	if setup.Err() != nil {
		writeFailure(c, errRoute)
		return
	}
	_ = c.SetDeadline(time.Time{})
	if _, err = c.Write([]byte{ready}); err != nil {
		return
	}
	// A worker rollback must interrupt in-flight route/DNS lookups as well
	// as the wait for the next tick. Release the resolver and utun promptly.
	watch, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	go func() { var one [1]byte; _, _ = c.Read(one[:]); stopWatch() }()
	ticker := time.NewTicker(8 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-watch.Done():
			return
		case <-ticker.C:
			if err := verifyRoutes(watch, command, u, plan); err != nil {
				writeFailure(c, err)
				return
			}
			if err := checkDNS(watch, command); err != nil {
				writeFailure(c, err)
				return
			}
		}
	}
}

func readReady(c net.Conn) error {
	var code [1]byte
	if _, err := io.ReadFull(c, code[:]); err != nil {
		return err
	}
	if code[0] != ready {
		return statusError(code[0])
	}
	return nil
}
func sendFD(c *net.UnixConn, f *os.File) error {
	rights := unix.UnixRights(int(f.Fd()))
	_, _, err := c.WriteMsgUnix([]byte{1}, rights, nil)
	return err
}
func receiveFD(c *net.UnixConn) (*os.File, error) {
	var data [1]byte
	control := make([]byte, unix.CmsgSpace(4))
	_, n, flags, _, err := c.ReadMsgUnix(data[:], control)
	if err != nil || flags&unix.MSG_CTRUNC != 0 {
		return nil, core.ErrBinding
	}
	msgs, e := unix.ParseSocketControlMessage(control[:n])
	if e != nil || len(msgs) != 1 {
		return nil, core.ErrBinding
	}
	fds, e := unix.ParseUnixRights(&msgs[0])
	if e != nil || len(fds) != 1 {
		return nil, core.ErrBinding
	}
	fd := fds[0]
	unix.CloseOnExec(fd)
	if unix.SetNonblock(fd, true) != nil {
		_ = unix.Close(fd)
		return nil, core.ErrBinding
	}
	return os.NewFile(uintptr(fd), "desktop-tun"), nil
}

// Each outbound socket is pinned to the physical interface captured before
// installing capture routes. No exception is installed for an entire subnet.
type physical struct {
	current atomic.Pointer[uplink]
	probeMu sync.Mutex
	checked time.Time
	last    uplink
}

func (p *physical) LookupPeer(ctx context.Context, host string) ([]string, error) {
	u := p.current.Load()
	if u == nil && ctx.Value(manualDirectCheck{}) == true {
		u = p.probeUplink()
	}
	if u == nil || !u.valid() {
		return nil, core.ErrBinding
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, proto, _ string) (net.Conn, error) {
		return u.dialer().DialContext(ctx, proto, net.JoinHostPort(u.DNS[0], "53"))
	}}
	return resolver.LookupHost(ctx, host)
}

func (p *physical) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	u := p.current.Load()
	if u == nil && ctx.Value(manualDirectCheck{}) == true {
		u = p.probeUplink()
	}
	if u == nil || !u.valid() {
		return nil, core.ErrBinding
	}
	return u.DialContext(ctx, network, address)
}

// A manual check before the first connection only reads the network.
// Do not create a TUN or rewrite any system route for these probes.
func (p *physical) probeNetwork() (string, []string) {
	if name, dns := p.network(); name != "" {
		return name, dns
	}
	if u := p.probeUplink(); u != nil {
		return u.Name, u.DNS
	}
	return "", nil
}

// A batch may have hundreds of probes. Reuse the read-only interface
// inspection briefly, without publishing it as the active TUN uplink.
func (p *physical) probeUplink() *uplink {
	p.probeMu.Lock()
	defer p.probeMu.Unlock()
	if time.Since(p.checked) < 5*time.Second && p.last.valid() {
		u := p.last
		return &u
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	routes, err := readRoutes()
	if err != nil {
		return nil
	}
	u, err := inspectNetwork(ctx, command, routes)
	if err != nil {
		return nil
	}
	iface, err := net.InterfaceByName(u.Name)
	if err != nil {
		return nil
	}
	u.Index = iface.Index
	if !u.valid() {
		return nil
	}
	p.checked, p.last = time.Now(), u
	return &u
}
func (p *physical) network() (string, []string) {
	if u := p.current.Load(); u != nil && u.valid() {
		return u.Name, u.DNS
	}
	return "", nil
}
func (p *physical) start(ctx context.Context, client tunnelClient, k *core.Core, mode string) (*capture, error) {
	setup, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	conn, err := client.request(setup, tunnelRequest{ID: rand.Text(), Capture: true})
	if err != nil {
		return nil, err
	}
	c := conn.(*net.UnixConn)
	ok := false
	defer func() {
		if !ok {
			_ = c.Close()
		}
	}()
	deadline, _ := setup.Deadline()
	_ = c.SetDeadline(deadline)
	if _, err = c.Write([]byte{ready}); err != nil {
		return nil, err
	}
	dev, err := receiveFD(c)
	if err != nil {
		return nil, err
	}
	var u uplink
	if json.NewDecoder(io.LimitReader(c, 4096)).Decode(&u) != nil || !u.valid() || !tunnelName.MatchString(u.Capture) {
		_ = dev.Close()
		return nil, core.ErrBinding
	}
	p.current.Store(&u)
	defer func() {
		if !ok {
			p.current.CompareAndSwap(&u, nil)
		}
	}()
	stack, err := packet.Start(dev, packet.Config{Router: k, Mode: mode, Query: u.query})
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	defer func() {
		if !ok {
			stack.Close()
		}
	}()
	if _, err = c.Write([]byte{ready}); err != nil {
		return nil, err
	}
	if err = readReady(c); err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	ok = true
	stop, finish := context.WithCancel(ctx)
	done := make(chan struct{})
	link := &capture{name: u.Capture, done: done, stop: func() { finish(); <-done },
		probe: func() error { return checkInternet(stop, u) }}
	go func() {
		defer close(done)
		defer finish()
		lost := make(chan error, 1)
		go func() { lost <- readReady(c); close(lost) }()
		select {
		case link.cause = <-lost:
		case <-stack.Done():
		case <-stop.Done():
		}
		p.current.CompareAndSwap(&u, nil)
		_ = c.CloseWrite()
		select {
		case <-lost:
		case <-time.After(2 * time.Second):
		}
		_ = c.Close()
		stack.Close()
	}()
	return link, nil
}
