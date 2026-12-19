package sitecheck

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hvpn/core"
)

// Each explicit browser check gets a short-lived CONNECT endpoint. It never
// terminates TLS. Only the configured service's HTTPS hosts may be reached.
type Browser struct {
	mu     sync.Mutex
	cancel context.CancelFunc
}
type Ticket struct {
	Port    int
	URL     string
	Domains []string
}

func (b *Browser) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cancel != nil {
		b.cancel()
		b.cancel = nil
	}
}
func (b *Browser) Start(parent context.Context, c *core.Core, st core.Status, spec Spec) (Ticket, error) {
	s, ok := spec.Resolve()
	u, err := url.Parse(s.URL)
	if !ok || err != nil || u.Scheme != "https" || u.Port() != "" || !spec.Valid() || st.State != core.Connected || st.ProfileID == core.General || st.SessionID == 0 {
		return Ticket{}, core.ErrConfig
	}
	if spec.Service == "" {
		host := strings.ToLower(u.Hostname())
		if !domainPattern.MatchString(host) || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") {
			return Ticket{}, core.ErrConfig
		}
		s.Domains = []string{host}
	}
	if !s.validURL(u) {
		return Ticket{}, core.ErrConfig
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return Ticket{}, err
	}
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	b.mu.Lock()
	if b.cancel != nil {
		b.cancel()
	}
	b.cancel = cancel
	b.mu.Unlock()
	context.AfterFunc(ctx, func() { ln.Close() })
	go func() {
		var remaining atomic.Int64
		remaining.Store(24 << 20)
		for range 96 {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go relay(ctx, client, s, spec.Service == "", Pinned(c, st.ProfileID, st.SessionID), &remaining)
		}
		ln.Close()
	}()
	return Ticket{ln.Addr().(*net.TCPAddr).Port, s.URL, s.Domains}, nil
}

type limitedWriter struct {
	w    io.Writer
	left *atomic.Int64
}

func (w limitedWriter) Write(p []byte) (int, error) {
	if w.left.Add(-int64(len(p))) < 0 {
		return 0, errors.New("diagnostic limit")
	}
	return w.w.Write(p)
}
func relay(ctx context.Context, client net.Conn, s Service, exact bool, dial Dial, budget *atomic.Int64) {
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	client.SetDeadline(time.Now().Add(4 * time.Second))
	reader := &io.LimitedReader{R: client, N: 8192}
	input := bufio.NewReader(reader)
	req, err := http.ReadRequest(input)
	if err != nil || req.Method != http.MethodConnect || req.ContentLength != 0 || len(req.TransferEncoding) > 0 {
		return
	}
	host, port, err := net.SplitHostPort(req.Host)
	host = strings.ToLower(host)
	if err != nil || port != "443" || !domainPattern.MatchString(host) || !s.Allows(host) || exact && host != s.Domains[0] || budget.Load() <= 0 {
		io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
		return
	}
	remote, err := dial(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer remote.Close()
	end := context.AfterFunc(ctx, func() { remote.Close() })
	defer end()
	until, _ := ctx.Deadline()
	client.SetDeadline(until)
	remote.SetDeadline(until)
	if _, err = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	reader.N = 24 << 20
	go func() { io.Copy(limitedWriter{remote, budget}, input); remote.Close() }()
	io.Copy(limitedWriter{client, budget}, remote)
}
