package desktop

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// launchd keeps the privileged helper available. Only a live application
// connection owns the user-side core, timers, TUN and protocol sessions.
type sessionHost struct {
	mu    sync.Mutex
	id    string
	app   *controller
	start func(context.Context) *controller
}

func exchange(in io.Reader, out io.Writer, handle func(request) snapshot) error {
	var q request
	if json.NewDecoder(io.LimitReader(in, 50<<20)).Decode(&q) != nil {
		return errHost
	}
	return json.NewEncoder(out).Encode(handle(q))
}

func (h *sessionHost) serve(ctx context.Context, c net.Conn, release func()) {
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	_ = exchange(c, c, func(q request) snapshot {
		// Installer can verify the worker before the first application opens.
		// This request never reaches the controller, catalogue or TUN.
		if q.Version == apiVersion && q.Action == "service-ready" {
			return snapshot{Version: apiVersion, Service: true}
		}
		if q.Version != apiVersion || len(q.AppID) != 36 {
			return failure("Обнови приложение и системную службу из одного пакета Hvpn.")
		}
		if q.Action == "app-session" {
			return h.own(ctx, c, q.AppID, release)
		}
		h.mu.Lock()
		app, id := h.app, h.id
		h.mu.Unlock()
		if id != "" && id != q.AppID {
			return failure("Служба занята другим экземпляром Hvpn.")
		}
		if app == nil {
			// WebKit can request the initial state before app-session has
			// finished loading the catalogue. The panel retries on its next poll.
			return panelReply(503, object{"error": "Подключаемся к службе Hvpn…"})
		}
		return app.handle(q)
	})
}

func (h *sessionHost) own(ctx context.Context, c net.Conn, id string, release func()) snapshot {
	h.mu.Lock()
	if h.id != "" {
		h.mu.Unlock()
		return failure("Служба занята другим экземпляром Hvpn.")
	}
	h.id = id
	h.mu.Unlock()
	release()
	_ = c.SetDeadline(time.Time{})
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, c)
		cancel()
	}()
	app := h.start(life)
	h.mu.Lock()
	h.app = app
	h.mu.Unlock()
	<-life.Done()
	h.mu.Lock()
	h.app = nil
	h.mu.Unlock()
	// Invalidate outstanding API calls before closing the core. Wait for any
	// synchronous preferences edit that already held the panel lock.
	if app.board != nil {
		app.board.mu.Lock()
		defer app.board.mu.Unlock()
	}
	app.close()
	h.mu.Lock()
	h.id = ""
	h.mu.Unlock()
	return snapshot{Version: apiVersion}
}

// This validates the socket file only. A crashed service can leave it behind.
func apiSocketPresent() bool {
	if !safeRoot(stateDir) {
		return false
	}
	f, err := os.Lstat(apiPath)
	return err == nil && f.Mode()&os.ModeSocket != 0 && f.Mode().Perm() == 0600 && int(f.Sys().(*syscall.Stat_t).Uid) == os.Getuid()
}

// The application alone owns the write end of stdin. EOF also happens on a
// crash or force quit, independently of WebKit, window visibility and timers.
func appSession(ctx context.Context, parent io.Reader, path string) error {
	var id [36]byte
	if _, err := io.ReadFull(parent, id[:]); err != nil {
		return errHost
	}
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, parent)
		cancel()
	}()
	for life.Err() == nil {
		if path != apiPath || apiSocketPresent() {
			dial := net.Dialer{Timeout: time.Second}
			if raw, err := dial.DialContext(life, "unix", path); err == nil {
				c := raw.(*net.UnixConn)
				closed := context.AfterFunc(life, func() {
					_ = c.CloseWrite()
					_ = c.SetReadDeadline(time.Now().Add(6 * time.Second))
				})
				if life.Err() == nil && json.NewEncoder(c).Encode(request{Version: apiVersion, Action: "app-session", AppID: string(id[:])}) == nil {
					// The service closes the connection after releasing routes and DNS.
					_, _ = io.Copy(io.Discard, c)
				}
				closed()
				_ = c.Close()
			}
		}
		select {
		case <-life.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
	return nil
}
