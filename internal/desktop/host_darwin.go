package desktop

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"hvpn/catalog"
	"hvpn/core"
	"hvpn/drivers/openvpn"
)

const (
	binaries   = "/Library/PrivilegedHelperTools/ru.hvpn.desktop"
	ownerFile  = "/var/db/ru.hvpn.desktop/owner"
	stateDir   = "/var/run/ru.hvpn.desktop"
	apiPath    = stateDir + "/api.sock"
	tunnelPath = stateDir + "/openvpn.sock"
)

var errHost = errors.New("desktop host unavailable")

func safeRoot(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode()&os.ModeSymlink == 0 && st.Sys().(*syscall.Stat_t).Uid == 0 && st.Mode().Perm()&0022 == 0
}

func listen(path string, uid int) (*net.UnixListener, error) {
	if f, e := os.Lstat(path); e == nil {
		if f.Mode()&os.ModeSocket == 0 {
			return nil, errHost
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if os.Chmod(path, 0600) != nil || os.Chown(path, uid, -1) != nil {
		_ = l.Close()
		return nil, errHost
	}
	return l, nil
}

func accept(ctx context.Context, l net.Listener, serve func(context.Context, net.Conn, func())) {
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	var active sync.WaitGroup
	defer active.Wait()
	limit := make(chan struct{}, 128)
	for {
		c, e := l.Accept()
		if e != nil {
			return
		}
		select {
		case limit <- struct{}{}:
			active.Add(1)
			go func() {
				defer active.Done()
				release := sync.OnceFunc(func() { <-limit })
				defer release()
				end := context.AfterFunc(ctx, func() { _ = c.Close() })
				defer end()
				defer c.Close()
				serve(ctx, c, release)
			}()
		default:
			_ = c.Close()
		}
	}
}

// Only the root daemon creates the IPC namespace. Command sockets belong to
// the account selected by Installer. The tunnel socket additionally requires
// a random per-worker capability sent by an inherited pipe, never argv.
func supervise(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errHost
	}
	for _, path := range []string{binaries, binaries + "/hvpn-service", binaries + "/openvpn", binaries + "/xray", filepath.Dir(ownerFile), ownerFile} {
		if !safeRoot(path) {
			return errHost
		}
	}
	data, err := os.ReadFile(ownerFile)
	if err != nil {
		return errHost
	}
	id := strings.TrimSpace(string(data))
	account, err := user.LookupId(id)
	if err != nil {
		return errHost
	}
	uid, e1 := strconv.ParseUint(id, 10, 32)
	gid, e2 := strconv.ParseUint(account.Gid, 10, 32)
	if e1 != nil || e2 != nil || uid < 501 || uid >= 1<<31 || !filepath.IsAbs(account.HomeDir) {
		return errHost
	}
	// launchd starts with umask 077. Allow the worker and UI to traverse
	// the directory, while only root can replace socket paths.
	if err = os.MkdirAll(stateDir, 0711); err != nil || !safeRoot(stateDir) || os.Chmod(stateDir, 0711) != nil {
		return errHost
	}
	api, err := listen(apiPath, int(uid))
	if err != nil {
		return err
	}
	defer api.Close()
	priv, err := listen(tunnelPath, int(uid))
	if err != nil {
		return err
	}
	defer priv.Close()
	fd, err := api.File()
	if err != nil {
		return err
	}
	defer fd.Close()
	token := rand.Text()
	cmd := exec.Command(binaries+"/hvpn-service", "worker")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}}}
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + account.HomeDir, "USER=" + account.Username, "TMPDIR=/tmp"}
	cmd.ExtraFiles = []*os.File{fd}
	cmd.Stdin = strings.NewReader(token)
	if err = cmd.Start(); err != nil {
		return errHost
	}
	bc := &broker{binary: binaries + "/openvpn", secret: token, live: map[string]core.Session{}}
	bc.begin = bc.capture
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	stopped := make(chan struct{})
	go func() { accept(life, priv, bc.serve); close(stopped) }()
	exit := make(chan error, 1)
	go func() { exit <- cmd.Wait() }()
	select {
	case err = <-exit:
	case <-ctx.Done():
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exit:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-exit
		}
	}
	cancel()
	<-stopped
	return err
}

func worker(ctx context.Context) error {
	if os.Geteuid() < 501 {
		return errHost
	}
	key, err := io.ReadAll(io.LimitReader(os.Stdin, 64))
	if err != nil || len(key) < 20 {
		return errHost
	}
	fd := os.NewFile(3, "desktop")
	ln, err := net.FileListener(fd)
	_ = fd.Close()
	if err != nil {
		return errHost
	}
	defer ln.Close()
	client := tunnelClient{path: tunnelPath, secret: string(key)}
	home, err := os.UserHomeDir()
	if err != nil {
		return errHost
	}
	host := &sessionHost{start: func(life context.Context) *controller {
		outside := new(physical)
		app := &controller{service: true, runtime: catalog.Runtime{
			XrayBinary: binaries + "/xray", CheckAddress: "www.gstatic.com:443", Direct: outside, XrayNetwork: outside.probeNetwork,
			OpenVPNTransport: func(d openvpn.Driver) core.Driver { return delegated{Driver: d, client: client, outside: outside} },
			Credentials:      auth,
		}}
		app.checkUplink = func(ctx context.Context) error {
			u := outside.probeUplink()
			if u == nil {
				return errUplink
			}
			return checkInternet(ctx, *u)
		}
		app.startCapture = func(k *core.Core, mode string) (*capture, error) { return outside.start(life, client, k, mode) }
		board := newBoard(life, app, home, binaries+"/management.pyz")
		board.probeNetwork = newNetworkProbe()
		board.initialize()
		if life.Err() == nil {
			go board.maintain()
			go board.watchVPNs()
		}
		return app
	}}
	accept(ctx, ln, host.serve)
	return nil
}

// Native UI bridge. Credentials travel through stdin, never through the
// process list, files, shell, environment variables or a TCP control port.
func ui() error {
	var q request
	if json.NewDecoder(io.LimitReader(os.Stdin, 50<<20)).Decode(&q) != nil {
		return errHost
	}
	q.Version = apiVersion
	if q.Action == "preview" {
		a := newController(false, catalog.Runtime{})
		defer a.close()
		return json.NewEncoder(os.Stdout).Encode(a.handle(q))
	}
	if q.Action == "panel-preview" || !apiSocketPresent() {
		return offline(q)
	}
	return forwardUI(apiPath, q, os.Stdout, offline)
}

func forwardUI(path string, q request, out io.Writer, local func(request) error) error {
	result, err := callService(path, q, 18*time.Second)
	if err != nil {
		// A refused or missing socket received no request. The local board
		// itself requires Local=true for edits and rejects VPN commands.
		var op *net.OpError
		absent := errors.As(err, &op) && op.Op == "dial" &&
			(errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT))
		// If the worker died after accepting a request, only a read may be
		// retried. Never replay a write whose outcome is unknown.
		endpoint, _, _ := strings.Cut(q.Path, "?")
		read := (endpoint == "/api/hvpn/state" || endpoint == "/api/hvpn/history") &&
			(len(q.Body) == 0 || bytes.Equal(bytes.TrimSpace(q.Body), []byte("null")))
		lost := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
			errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || os.IsTimeout(err)
		if q.Action != "panel" || !(absent || read && lost) {
			return errHost
		}
		return local(q)
	}
	return json.NewEncoder(out).Encode(result)
}

func callService(path string, q request, timeout time.Duration) (snapshot, error) {
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return snapshot{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if err := json.NewEncoder(c).Encode(q); err != nil {
		return snapshot{}, err
	}
	var result snapshot
	if err := json.NewDecoder(io.LimitReader(c, 64<<20)).Decode(&result); err != nil {
		return snapshot{}, err
	}
	if result.Version != apiVersion {
		return snapshot{}, errHost
	}
	return result, nil
}

func checkService(path string) error {
	result, err := callService(path, request{Version: apiVersion, Action: "service-ready"}, time.Second)
	if err != nil || !result.Service {
		return errHost
	}
	return nil
}

func offline(q request) error {
	if q.Action != "panel" && q.Action != "panel-preview" {
		return errHost
	}
	exe, err := os.Executable()
	if err != nil {
		return errHost
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return errHost
	}
	program := filepath.Join(filepath.Dir(exe), "..", "Resources", "management.pyz")
	a := &controller{}
	b := newBoard(context.Background(), a, home, program)
	return json.NewEncoder(os.Stdout).Encode(b.handle(q))
}
func Run() error {
	if len(os.Args) == 1 {
		return ui()
	}
	if len(os.Args) != 2 {
		return errHost
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch os.Args[1] {
	case "check-service":
		if !safeRoot(stateDir) {
			return errHost
		}
		return checkService(apiPath)
	case "app-session":
		return appSession(ctx, os.Stdin, apiPath)
	case "service":
		return supervise(ctx)
	case "worker":
		return worker(ctx)
	}
	return errHost
}
