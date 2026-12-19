package desktop

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// Keep the Unix path below Darwin's sockaddr_un limit.
func bridgeSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "hv-bridge-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "api.sock")
}

func TestStaleSocketAndServiceRecovery(t *testing.T) {
	path := bridgeSocket(t)
	listen := func() *net.UnixListener {
		l, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: path})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := listen()
	l.SetUnlinkOnClose(false)
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if f, err := os.Lstat(path); err != nil || f.Mode()&os.ModeSocket == 0 {
		t.Fatal("need a stale socket")
	}
	if checkService(path) == nil {
		t.Fatal("orphan socket declared ready")
	}

	home := t.TempDir()
	b := newBoard(t.Context(), &controller{}, home, "unused")
	b.pub = publication{Revision: 7, State: json.RawMessage(`{"version":2,"profiles":[{"id":"personal","configs":[{"id":"sub"}]},{"id":"general"}]}`), Geo: object{}}
	q := request{Version: apiVersion, AppID: "00000000-0000-0000-0000-000000000000", Action: "panel", Path: "/api/hvpn/state?revision=7&instance=old"}
	var out bytes.Buffer
	fallbacks := 0
	local := func(q request) error {
		fallbacks++
		return json.NewEncoder(&out).Encode(b.handle(q))
	}
	call := func(q request) int {
		t.Helper()
		out.Reset()
		if err := forwardUI(path, q, &out, local); err != nil {
			t.Fatal(err)
		}
		var reply struct {
			Panel struct {
				Status int
				Data   struct {
					State     json.RawMessage
					Readiness struct{ Local bool }
				}
			}
		}
		if err := json.Unmarshal(out.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		if reply.Panel.Status == 200 && (!reply.Panel.Data.Readiness.Local || !bytes.Equal(reply.Panel.Data.State, b.pub.State)) {
			t.Fatal("missing local catalogue")
		}
		return reply.Panel.Status
	}
	if call(q) != 200 {
		t.Fatal("no local state on refused socket")
	}
	write := q
	write.Body = json.RawMessage("{}")
	if call(write) != 400 {
		t.Fatal("service edit silently became a local edit")
	}
	write.Path = "/api/hvpn/action"
	write.Body = json.RawMessage(`{"action":"start-routing","profileId":"general"}`)
	if call(write) != 400 {
		t.Fatal("offline routing allowed")
	}
	if _, err := os.Stat(b.dir); !os.IsNotExist(err) {
		t.Fatal("changed local storage")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if call(q) != 200 || fallbacks != 4 {
		t.Fatal("lost local read during socket replacement")
	}

	l = listen()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	h := &sessionHost{start: func(context.Context) *controller {
		t.Error("readiness must never start the app")
		return &controller{}
	}}
	go func() { defer close(done); accept(ctx, l, h.serve) }()
	defer func() { cancel(); <-done }()
	if err := checkService(path); err != nil {
		t.Fatal(err)
	}
	// A real response from a recovering worker must win over offline data.
	if call(q) != 503 || fallbacks != 4 {
		t.Fatal("still in local mode after service recovered")
	}
}

func TestBridgeDoesNotReplayEdits(t *testing.T) {
	for _, test := range []struct {
		name         string
		body         json.RawMessage
		wantFallback bool
	}{
		{"read", nil, true},
		{"old helper", json.RawMessage("null"), true},
		{"edit", json.RawMessage("{}"), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := bridgeSocket(t)
			ln, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			done := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err == nil {
					err = json.NewDecoder(c).Decode(new(request))
					c.Close() // request accepted, no reply
				}
				done <- err
			}()
			q := request{Version: apiVersion, Action: "panel", Path: "/api/hvpn/state", Local: true, Body: test.body}
			fallback := false
			err = forwardUI(path, q, io.Discard, func(request) error { fallback = true; return nil })
			if readErr := <-done; readErr != nil {
				t.Fatal(readErr)
			}
			if fallback != test.wantFallback || (err == nil) != test.wantFallback {
				t.Fatal("unsafe fallback", fallback, err)
			}
		})
	}
}
