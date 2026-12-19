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
	"path/filepath"
	"testing"
	"time"

	"hvpn/core"
	"hvpn/drivers/openvpn"
)

// Exercise the actual framing and lifetime of the privileged channel with
// a local fake session. No launchd job, engine, credential or route is used.
type echoSession struct{ echoDialer }

func (echoSession) Close() error          { return nil }
func (echoSession) Done() <-chan struct{} { return nil }

func TestBrokerTransport(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "hvpn-ipc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "broker.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	id := rand.Text()
	b := &broker{secret: rand.Text(), live: map[string]core.Session{id: echoSession{}}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	done := make(chan struct{})
	go func() { accept(ctx, l, b.serve); close(done) }()
	defer func() { cancel(); <-done }()
	client := tunnelClient{path: path, secret: b.secret}
	if _, err := client.request(ctx, tunnelRequest{ID: rand.Text(), Open: &openvpn.Bundle{Config: []byte("script-security 2\n")}}); !errors.Is(err, core.ErrConfig) {
		t.Fatal("unsafe config", err)
	}
	if _, err := client.request(ctx, tunnelRequest{ID: rand.Text(), Destination: "echo.invalid:443"}); err == nil {
		t.Fatal("foreign session accepted")
	}
	lcl := &lease{id: id, client: client}
	udp, err := lcl.DialContext(ctx, "udp", "echo.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = udp.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = udp.Write([]byte("datagram"))
	bufUDP := make([]byte, 100)
	n, err := udp.Read(bufUDP)
	if err != nil || string(bufUDP[:n]) != "datagram" {
		t.Fatal("UDP framing", err)
	}
	_ = udp.Close()
	conn, err := client.request(ctx, tunnelRequest{ID: id, Destination: "echo.invalid:443"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	const payload = "local echo"
	if _, err = io.WriteString(conn, payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err = io.ReadFull(conn, buf); err != nil || string(buf) != payload {
		t.Fatal("bad relay", err)
	}
	cancel()
	if _, err = conn.Read(buf); err != io.EOF {
		t.Fatal("stream survived broker shutdown", err)
	}
}
func TestUIProtocol(t *testing.T) {
	a := fixture(t)
	secret := rand.Text()
	data, err := json.Marshal(request{Action: "status", Version: apiVersion, Login: secret, Pass: secret})
	if err != nil {
		t.Fatal(err)
	}
	var result bytes.Buffer
	if err = exchange(bytes.NewReader(data), &result, a.handle); err != nil {
		t.Fatal(err)
	}
	var reply snapshot
	if json.Unmarshal(result.Bytes(), &reply) != nil || reply.Version != apiVersion || !reply.Service || bytes.Contains(result.Bytes(), []byte(secret)) {
		t.Fatal("unsafe UI response")
	}
	if exchange(bytes.NewReader(make([]byte, 8193)), io.Discard, a.handle) == nil {
		t.Fatal("malformed request accepted")
	}
}

// Swift omits Body for reads. The helper decodes that message and encodes
// it again before the worker calls exchange. Older helpers sent Body:null.
func TestPanelStateAcrossBridge(t *testing.T) {
	a := fixture(t)
	b := newBoard(t.Context(), a, t.TempDir(), "no editor expected")
	b.pub = publication{Revision: 7, State: json.RawMessage(`{"version":2,"profiles":[{"id":"home"},{"id":"general"}]}`), Geo: object{}}
	for _, tc := range []struct {
		name, path              string
		nullBody, local, cached bool
	}{
		{name: "first load", path: "state"},
		{name: "previous helper", path: "state", nullBody: true},
		{name: "service became available", path: "state", nullBody: true, local: true},
		{name: "poll", path: "state?revision=7&instance=" + b.id, cached: true},
		{name: "previous helper poll", path: "state?revision=7&instance=" + b.id, nullBody: true, cached: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			message := object{"Action": "panel", "Path": "/api/hvpn/" + tc.path, "Local": tc.local}
			if tc.nullBody {
				message["Body"] = nil
			}
			raw, err := json.Marshal(message)
			var q request
			if err != nil || json.Unmarshal(raw, &q) != nil {
				t.Fatal("invalid panel request")
			}
			q.Version = apiVersion
			var wire, result bytes.Buffer
			if err := json.NewEncoder(&wire).Encode(q); err != nil {
				t.Fatal(err)
			}
			if !tc.nullBody && bytes.Contains(wire.Bytes(), []byte(`"Body"`)) {
				t.Error("missing body must stay absent for older workers")
			}
			if err := exchange(&wire, &result, a.handle); err != nil {
				t.Fatal(err)
			}
			var reply struct {
				Panel struct {
					Status int
					Data   struct {
						State    json.RawMessage
						Revision int
					}
				}
			}
			if err := json.Unmarshal(result.Bytes(), &reply); err != nil {
				t.Fatal(err)
			}
			want := b.pub.State
			if tc.cached {
				want = json.RawMessage("null")
			}
			if reply.Panel.Status != 200 || reply.Panel.Data.Revision != 7 || !bytes.Equal(reply.Panel.Data.State, want) {
				t.Fatalf("read failed or returned wrong state (status %d)", reply.Panel.Status)
			}
		})
	}
}
