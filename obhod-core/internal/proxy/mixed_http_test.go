// SPDX-License-Identifier: GPL-3.0-or-later
package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// Both endpoints use the same flag. Once a write has already failed, the
// other endpoint may still have buffered bytes, but there is no next request
// on these connections. Do not wait for another block from its live socket.
type httpTransferTestEnd struct {
	net.Conn
	failed   *atomic.Bool
	draining chan struct{}
	closed   atomic.Bool
}

func (s *httpTransferTestEnd) Write(p []byte) (int, error) {
	n, err := s.Conn.Write(p)
	if err != nil {
		s.failed.Store(true)
	}
	return n, err
}

func (s *httpTransferTestEnd) Read(p []byte) (int, error) {
	if s.failed.Load() && !s.closed.Load() {
		select {
		case s.draining <- struct{}{}:
		default:
		}
	}
	return s.Conn.Read(p)
}

func (s *httpTransferTestEnd) Close() error {
	s.closed.Store(true)
	return s.Conn.Close()
}

func TestMixedHTTPEndOfTransfer(t *testing.T) {
	for _, mode := range []string{"length", "length-close", "chunks", "chunks-close", "upload", "complete", "complete-chunks"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a, client := net.Pipe()
			b, peer := net.Pipe()
			for _, c := range []net.Conn{a, b, client, peer} {
				defer c.Close()
			}
			for _, c := range []net.Conn{client, peer} {
				if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			var failed atomic.Bool
			draining := make(chan struct{}, 1)
			local := &httpTransferTestEnd{Conn: a, failed: &failed, draining: draining}
			up := &httpTransferTestEnd{Conn: b, failed: &failed, draining: draining}
			var dials atomic.Int32
			m := startTestMixed(t, func(_ context.Context, network string, d M.Socksaddr) (net.Conn, error) {
				if network != "tcp" || d.String() != "127.0.0.1:30121" {
					return nil, fmt.Errorf("dial %s %s", network, d)
				}
				dials.Add(1)
				return up, nil
			})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer local.Close()
				m.http(ctx, local, bufio.NewReader(local))
			}()
			const addr = "http://127.0.0.1:30121/stream HTTP/1.1\r\nHost: 127.0.0.1:30121\r\n"
			send := func(c net.Conn, p string) {
				t.Helper()
				if n, err := io.WriteString(c, p); err != nil || n != len(p) {
					t.Fatalf("write %d/%d: %v", n, len(p), err)
				}
			}
			upload := mode == "upload"
			complete := strings.HasPrefix(mode, "complete")
			if upload {
				// The destination hung up while the client is still uploading.
				peer.Close()
				send(client, "POST "+addr+"Content-Length: 32768\r\n\r\n")
				sent := make(chan struct{})
				go func() {
					defer close(sent)
					io.WriteString(client, strings.Repeat("x", 16384))
				}()
				reply := make(chan string, 1)
				go func() {
					r, _ := bufio.NewReader(client).ReadString('\n')
					reply <- r
				}()
				defer func() {
					client.Close()
					<-sent
					r := <-reply
					if !strings.Contains(r, "502") && !t.Failed() {
						t.Errorf("missing HTTP response %q", r)
					}
				}()
			} else {
				send(client, "GET "+addr+"\r\n")
				req, err := http.ReadRequest(bufio.NewReader(peer))
				if err != nil {
					t.Fatal(err)
				}
				if req.RequestURI != "/stream" || !req.Close {
					t.Fatalf("unexpected request %q close=%v", req.RequestURI, req.Close)
				}
				req.Body.Close()
				header := "HTTP/1.1 200 OK\r\n"
				if strings.HasSuffix(mode, "-close") {
					header += "Connection: close\r\n"
				}
				chunked := strings.Contains(mode, "chunks")
				body := func(s string) string { return s }
				end := ""
				if chunked {
					header += "Transfer-Encoding: chunked\r\n"
					body = func(s string) string { return fmt.Sprintf("%x\r\n%s\r\n", len(s), s) }
					end = "0\r\n\r\n"
				} else {
					header += "Content-Length: 9\r\n"
				}
				send(peer, header+"\r\n"+body("abc"))
				rd := bufio.NewReader(client)
				line, err := rd.ReadString('\n')
				if err != nil || !strings.HasPrefix(line, "HTTP/1.1 200 ") {
					t.Fatalf("%q %v", line, err)
				}
				for line != "\r\n" {
					if line, err = rd.ReadString('\n'); err != nil {
						t.Fatal(err)
					}
				}
				receive := func(want string) {
					t.Helper()
					data := make([]byte, len(want))
					if _, err := io.ReadFull(rd, data); err != nil || string(data) != want {
						t.Fatalf("body %q expected %q: %v", data, want, err)
					}
				}
				receive(body("abc"))
				if complete {
					send(peer, body("defghi")+end)
					receive(body("defghi") + end)
				} else {
					client.Close()
					send(peer, body("def"))
				}
			}
			select {
			case <-draining:
				t.Errorf("new read on an open socket after the other write failed, TCP=%d", m.Engine.Status(false).TCP)
				cancel()
			case <-done:
			case <-time.After(3 * time.Second):
				t.Errorf("did not finish, write error=%v TCP=%d", failed.Load(), m.Engine.Status(false).TCP)
				cancel()
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("cleanup")
			}
			if failed.Load() == complete || dials.Load() != 1 || !up.closed.Load() {
				t.Errorf("failure=%v dials=%d closed=%v", failed.Load(), dials.Load(), up.closed.Load())
			}
			if r := m.Engine.Status(false); r.TCP != 0 || r.Old != 0 {
				t.Fatalf("leases after cleanup: %+v", r)
			}
		})
	}
}

func TestMixedHTTPMessageBodies(t *testing.T) {
	for _, tc := range []struct{ method, framing, wire, want string }{
		{"POST", "Content-Length: 6", "abcdef", "abcdef"},
		{"POST", "Transfer-Encoding: chunked\r\nTrailer: X-Result", "3\r\nabc\r\n3\r\ndef\r\n0\r\nX-Result: ok\r\n\r\n", "abcdef"},
		{"POST", "Content-Length: 0", "", ""},
		{"HEAD", "Content-Length: 0", "", ""},
	} {
		t.Run(tc.method+"-"+strings.Fields(tc.framing)[1], func(t *testing.T) {
			local, client := net.Pipe()
			remote, server := net.Pipe()
			for _, c := range []net.Conn{local, remote, client, server} {
				defer c.Close()
			}
			for _, c := range []net.Conn{client, server} {
				if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			m := startTestMixed(t, func(_ context.Context, network string, d M.Socksaddr) (net.Conn, error) {
				if network != "tcp" || d.String() != "127.0.0.1:30121" {
					return nil, fmt.Errorf("unexpected dial")
				}
				return remote, nil
			})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer local.Close()
				m.http(t.Context(), local, bufio.NewReader(local))
			}()
			const address = "127.0.0.1:30121"
			req := tc.method + " http://" + address + "/upload?q=1 HTTP/1.1\r\nHost: " + address + "\r\n" + tc.framing + "\r\n\r\n" + tc.wire
			if _, err := io.WriteString(client, req); err != nil {
				t.Fatal(err)
			}
			got, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(got.Body)
			got.Body.Close()
			if err != nil || string(data) != tc.want || got.Method != tc.method || got.Host != address || got.RequestURI != "/upload?q=1" || !got.Close {
				t.Fatalf("request %s %q %q %q close=%v: %v", got.Method, got.Host, got.RequestURI, data, got.Close, err)
			}
			if strings.Contains(tc.framing, "chunked") && got.Trailer.Get("X-Result") != "ok" {
				t.Fatalf("trailer %v", got.Trailer)
			}
			// A HEAD response describes the representation but carries no body.
			reply, want := "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", "yes"
			if tc.method == "HEAD" {
				want = ""
			}
			if _, err := io.WriteString(server, reply+want); err != nil {
				t.Fatal(err)
			}
			answer, err := http.ReadResponse(bufio.NewReader(client), got)
			if err != nil {
				t.Fatal(err)
			}
			data, err = io.ReadAll(answer.Body)
			answer.Body.Close()
			if err != nil || answer.StatusCode != 200 || string(data) != want || answer.ContentLength != 3 {
				t.Fatalf("response %d length=%d %q: %v", answer.StatusCode, answer.ContentLength, data, err)
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("HTTP transfer not released")
			}
			if r := m.Engine.Status(false); r.TCP != 0 || r.Old != 0 {
				t.Fatalf("leases after transfer: %+v", r)
			}
		})
	}
}
