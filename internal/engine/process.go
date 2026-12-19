// Package engine owns only child processes started by this instance.
package engine

import (
	"bytes"
	"context"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"hvpn/core"
)

type Process struct {
	cmd  *exec.Cmd
	done chan struct{}
	once sync.Once
}

// The start context is deliberately separate from the lifetime of the child.
// Never inherit the parent environment, terminal, or stdout/stderr logs.
func Start(ctx context.Context, binary, dir string, stdin []byte, args ...string) (*Process, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !filepath.IsAbs(binary) {
		return nil, core.ErrEngine
	}
	cmd := exec.Command(binary, args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	if err := cmd.Start(); err != nil {
		return nil, core.ErrEngine
	}
	p := &Process{cmd: cmd, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(p.done) }()
	return p, nil
}
func (p *Process) Done() <-chan struct{} { return p.done }
func (p *Process) Close() error {
	p.once.Do(func() {
		select {
		case <-p.done:
			return
		default:
		}
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(1500 * time.Millisecond):
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	})
	return nil
}

// Await retries only while the process is starting its local listener.
func (p *Process) Await(ctx context.Context, ready func() bool) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-p.done:
			return core.ErrEngine
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if ready() {
			return nil
		}
		select {
		case <-p.done:
			return core.ErrEngine
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
