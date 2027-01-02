// SPDX-License-Identifier: GPL-3.0-or-later
package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
	M "github.com/sagernet/sing/common/metadata"
)

type mixedTestStore struct{ j persist.Journal }

func (s *mixedTestStore) Read() (persist.Journal, error) { return s.j, nil }
func (s *mixedTestStore) Write(j persist.Journal) error  { s.j = j; return nil }
func startTestMixed(t *testing.T, dial transport.DialFunc) *Mixed {
	t.Helper()
	cfg := []byte(`{"schema":1,"revision":"a","listen":"127.0.0.1:30120","final":"direct"}`)
	e, err := core.NewWithDial(cfg, &mixedTestStore{}, false, dial)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	if err := e.CommitStart(); err != nil {
		t.Fatal(err)
	}
	return &Mixed{Engine: e}
}

// Start the clock at the first application write. No sleeps or network sockets.
type mixedWriteBarrier struct {
	net.Conn
	once    sync.Once
	started chan struct{}
}

func (w *mixedWriteBarrier) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.started) })
	return w.Conn.Write(p)
}

func TestMixedBufferedLifecycle(t *testing.T) {
	const request = "CONNECT 127.0.0.1:30121 HTTP/1.1\r\nHost: 127.0.0.1:30121\r\n\r\n"
	const reply = "HTTP/1.1 200 Connection Established\r\n\r\n"
	const payload = "first application bytes"
	for _, mode := range []string{"stop", "cancel", "immediate", "success"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			local, client := net.Pipe()
			upstream, peer := net.Pipe()
			defer local.Close()
			defer client.Close()
			defer upstream.Close()
			defer peer.Close()
			blocked := &mixedWriteBarrier{Conn: upstream, started: make(chan struct{})}
			var calls atomic.Int32
			m := startTestMixed(t, func(_ context.Context, network string, d M.Socksaddr) (net.Conn, error) {
				if calls.Add(1) != 1 || network != "tcp" || d.String() != "127.0.0.1:30121" {
					return nil, errors.New("unexpected test destination")
				}
				return blocked, nil
			})
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				defer local.Close()
				m.http(ctx, local, bufio.NewReader(strings.NewReader(request+payload)))
			}()
			read := func(c net.Conn, want string) {
				t.Helper()
				if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				p := make([]byte, len(want))
				if _, err := io.ReadFull(c, p); err != nil || string(p) != want {
					t.Fatalf("read %q: %v", p, err)
				}
			}
			read(client, reply)
			select {
			case <-blocked.started:
			case <-finished:
				t.Fatal("transfer ended before first write")
			case <-time.After(3 * time.Second):
				t.Fatal("first write did not start")
			}
			if r := m.Engine.Status(false); r.TCP != 1 || calls.Load() != 1 {
				t.Fatal(r)
			}
			switch mode {
			case "stop":
				m.Engine.Close()
			case "cancel":
				cancel()
			case "immediate":
				raw := []byte(`{"schema":1,"revision":"b","base":"a","listen":"127.0.0.1:30120","final":"direct","rules":[{"id":"halt","network":"tcp","ports":[30121],"target":"block","immediate":true}]}`)
				if r := m.Engine.Change("apply", raw, "", ""); r.Result != "applied" {
					t.Fatal(r)
				}
			case "success":
				read(peer, payload)
				if err := peer.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(peer, "reply"); err != nil {
					t.Fatal(err)
				}
				read(client, "reply")
				cancel()
			}
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Errorf("still waiting for the receiver after %s, TCP=%d", mode, m.Engine.Status(false).TCP)
				peer.Close()
				client.Close()
				select {
				case <-finished:
				case <-time.After(3 * time.Second):
					t.Fatal("cleanup")
				}
			}
			if r := m.Engine.Status(false); r.TCP != 0 || r.Old != 0 || calls.Load() != 1 {
				t.Fatalf("not released: %+v", r)
			}
		})
	}
}

type mixedTemporary struct{ error }

func (mixedTemporary) Temporary() bool { return true }
func (mixedTemporary) Timeout() bool   { return false }

type mixedTestListener struct {
	calls int
	end   error
}

func (l *mixedTestListener) Accept() (net.Conn, error) {
	l.calls++
	if l.calls == 1 {
		return nil, mixedTemporary{errors.New("try again")}
	}
	return nil, l.end
}
func (*mixedTestListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (*mixedTestListener) Close() error   { return nil }
func TestMixedTransientAccept(t *testing.T) {
	l := &mixedTestListener{end: errors.New("listener stopped")}
	if err := new(Mixed).Serve(t.Context(), l); !errors.Is(err, l.end) || l.calls != 2 {
		t.Fatalf("attempts %d, error %v", l.calls, err)
	}
}
