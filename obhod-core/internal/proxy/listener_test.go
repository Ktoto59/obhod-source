// SPDX-License-Identifier: GPL-3.0-or-later
package proxy

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// The client is idle when Accept reports that the listener is gone. Closing
// the application must not depend on the client sending a request first.
type mixedIdleConn struct {
	net.Conn
	reading chan struct{}
	once    sync.Once
}

func (c *mixedIdleConn) Read(p []byte) (int, error) {
	c.once.Do(func() { close(c.reading) })
	return c.Conn.Read(p)
}

type mixedIdleListener struct {
	mixedTestListener
	idle *mixedIdleConn
}

func (l *mixedIdleListener) Accept() (net.Conn, error) {
	l.calls++
	if l.calls == 1 {
		return l.idle, nil
	}
	<-l.idle.reading
	return nil, l.end
}
func TestMixedListenerEndsWithIdleClient(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	defer local.Close()
	l := &mixedIdleListener{mixedTestListener: mixedTestListener{end: net.ErrClosed}, idle: &mixedIdleConn{Conn: local, reading: make(chan struct{})}}
	m := startTestMixed(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Serve(ctx, l) }()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Error("Serve waited for an idle client after permanent listener failure")
		cancel()
		remote.Close()
		<-done
	}
	if m.accepted.Load() != 0 {
		t.Fatalf("accepted=%d", m.accepted.Load())
	}
}
