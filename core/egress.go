package core

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// egress owns all sockets opened through one session. It also works for
// General, for which transport is nil and dialer is supplied by the host.
type egress struct {
	id                         uint64
	choice                     candidate
	since                      time.Time
	firstReady                 bool
	preference, preferredTotal int
	dialer                     Dialer
	transport                  Session
	done                       <-chan struct{}
	ctx                        context.Context
	cancel                     context.CancelFunc
	rx, tx                     atomic.Uint64
	mu                         sync.Mutex
	conns                      map[*stream]struct{}
}

func newEgress(id uint64, choice candidate, d Dialer, s Session) *egress {
	ctx, cancel := context.WithCancel(context.Background())
	return &egress{id: id, choice: choice, since: time.Now(), dialer: d, transport: s,
		ctx: ctx, cancel: cancel, conns: make(map[*stream]struct{})}
}

func (e *egress) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if e.ctx.Err() != nil {
		return nil, ErrLost
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(e.ctx, cancel)
	defer stop()
	conn, err := e.dialer.DialContext(ctx, network, address)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}
	if conn == nil {
		return nil, ErrLost
	}
	s := &stream{Conn: conn, owner: e}
	e.mu.Lock()
	if e.ctx.Err() != nil || ctx.Err() != nil {
		e.mu.Unlock()
		_ = conn.Close()
		if e.ctx.Err() != nil {
			return nil, ErrLost
		}
		return nil, ctx.Err()
	}
	e.conns[s] = struct{}{}
	e.mu.Unlock()
	return s, nil
}

func (e *egress) close() error {
	e.cancel()
	e.mu.Lock()
	sockets := e.conns
	e.conns = nil
	e.mu.Unlock()
	for conn := range sockets {
		_ = conn.Close()
	}
	if e.transport != nil {
		return e.transport.Close()
	}
	return nil
}

type stream struct {
	net.Conn
	owner *egress
	once  sync.Once
	err   error
}

func (s *stream) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	s.owner.rx.Add(uint64(n))
	return n, err
}

func (s *stream) Write(p []byte) (int, error) {
	n, err := s.Conn.Write(p)
	s.owner.tx.Add(uint64(n))
	return n, err
}

func (s *stream) CloseWrite() error {
	if w, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return ErrNetwork
}

func (s *stream) Close() error {
	s.once.Do(func() {
		s.err = s.Conn.Close()
		s.owner.mu.Lock()
		delete(s.owner.conns, s)
		s.owner.mu.Unlock()
	})
	return s.err
}
