// SPDX-License-Identifier: GPL-3.0-or-later
package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/owner"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/relay"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

type Mixed struct {
	Engine       *core.Engine
	accepted     atomic.Int32
	associations atomic.Int32
}

func (m *Mixed) Serve(ctx context.Context, l net.Listener) error {
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	// A terminal listener error ends this service. Wake the clients before
	// joining them, since the caller cannot cancel its context until we return.
	defer cancel()
	var backoff time.Duration
	for {
		c, err := l.Accept()
		if err != nil {
			if temporary, ok := err.(net.Error); ok && temporary.Temporary() && ctx.Err() == nil {
				backoff = min(time.Second, max(5*time.Millisecond, 2*backoff))
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(backoff):
					continue
				}
			}
			return err
		}
		backoff = 0
		limits := m.Engine.Config().Limits
		if int(m.accepted.Add(1)) > limits.TCP+limits.UDP {
			m.accepted.Add(-1)
			c.Close()
			continue
		}
		wg.Go(func() {
			defer m.accepted.Add(-1)
			defer c.Close()
			end := context.AfterFunc(ctx, func() { c.Close() })
			defer end()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			r := bufio.NewReader(c)
			start, err := r.Peek(1)
			if err != nil {
				return
			}
			ctx := owner.WithSocket(ctx, "tcp", M.AddrPortFromNet(c.RemoteAddr()), M.AddrPortFromNet(c.LocalAddr()))
			if start[0] == 5 {
				m.socks(ctx, c, r)
			} else {
				m.http(ctx, c, r)
			}
		})
	}
}
func (m *Mixed) socks(ctx context.Context, c net.Conn, r *bufio.Reader) {
	a, err := socks5.ReadAuthRequest(r)
	if err != nil {
		return
	}
	if !slices.Contains(a.Methods, socks5.AuthTypeNotRequired) {
		socks5.WriteAuthResponse(c, socks5.AuthResponse{Method: 255})
		return
	}
	if socks5.WriteAuthResponse(c, socks5.AuthResponse{}) != nil {
		return
	}
	req, err := socks5.ReadRequest(r)
	if err != nil {
		return
	}
	switch req.Command {
	case socks5.CommandConnect:
		m.tunnel(ctx, c, r, req.Destination, false)
	case socks5.CommandUDPAssociate:
		m.associate(ctx, c, r, req.Destination)
	default:
		socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeUnsupported})
	}
}
func (m *Mixed) tunnel(ctx context.Context, c net.Conn, r *bufio.Reader, dst M.Socksaddr, httpMode bool) {
	reject := func(code byte) {
		if httpMode {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		} else {
			socks5.WriteResponse(c, socks5.Response{ReplyCode: code})
		}
	}
	f, err := m.Engine.Acquire(ctx, "tcp", dst)
	if err != nil {
		reject(2)
		return
	}
	defer f.Release()
	up, err := f.Dial()
	if err != nil {
		reject(5)
		return
	}
	defer up.Close()
	if httpMode {
		_, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	} else {
		err = socks5.WriteResponse(c, socks5.Response{Bind: M.SocksaddrFromNet(c.LocalAddr())})
	}
	if err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	if n := r.Buffered(); n > 0 {
		// The relay only takes ownership after this write. A canceled lease
		// must also interrupt a receiver waiting for space in this interval.
		stop := context.AfterFunc(f.Context, func() { up.Close() })
		_, err = io.CopyN(up, r, int64(n))
		if !stop() || err != nil || f.Context.Err() != nil {
			return
		}
	}
	relay.Copy(f.Context, c, up)
}

func (m *Mixed) http(ctx context.Context, c net.Conn, r *bufio.Reader) {
	// Bound request header size, then remove the limit for the request body.
	limited := &io.LimitedReader{R: r, N: 32768}
	reader := bufio.NewReader(limited)
	req, err := http.ReadRequest(reader)
	if err != nil || limited.N <= 0 {
		return
	}
	limited.N = 1 << 62
	if req.Method == http.MethodConnect {
		dst, err := parseEndpoint(req.Host)
		if err != nil {
			return
		}
		// Both readers may contain pipelined TLS records.
		if n := reader.Buffered(); n > 0 {
			r = bufio.NewReader(io.MultiReader(io.LimitReader(reader, int64(n)), r))
			if _, err = r.Peek(n); err != nil {
				return
			}
		}
		m.tunnel(ctx, c, r, dst, true)
		return
	}
	if req.URL.Scheme != "http" || req.URL.Hostname() == "" || req.URL.User != nil {
		return
	}
	dest := req.URL.Host
	if req.URL.Port() == "" {
		dest = net.JoinHostPort(req.URL.Hostname(), "80")
	}
	dst, err := parseEndpoint(dest)
	if err != nil {
		return
	}
	reject := func() { io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n") }
	f, err := m.Engine.Acquire(ctx, "tcp", dst)
	if err != nil {
		reject()
		return
	}
	defer f.Release()
	up, err := f.Dial()
	if err != nil {
		reject()
		return
	}
	defer up.Close()
	stop := context.AfterFunc(f.Context, func() { up.Close(); c.Close() })
	defer stop()
	c.SetDeadline(time.Time{})
	req.RequestURI = ""
	req.Host = req.URL.Host
	req.Close = true
	for _, key := range []string{"Proxy-Authorization", "Proxy-Connection", "Connection", "Upgrade"} {
		req.Header.Del(key)
	}
	if err = writeHTTP(up, &req.Body, req.Write, func() {
		reject()
		c.Close()
	}); err != nil {
		return
	}
	resp, err := http.ReadResponse(bufio.NewReader(up), req)
	if err != nil {
		reject()
		return
	}
	resp.Close = true
	writeHTTP(c, &resp.Body, resp.Write, func() { up.Close() })
}

// Request.Write and Response.Write can close their body even on a failed
// write. For a parsed HTTP message Close can read until EOF. We never reuse
// these connections, so stop the source before closing an incomplete body.
func writeHTTP(dst io.Writer, body *io.ReadCloser, write func(io.Writer) error, abort func()) error {
	if src := *body; src != nil && src != http.NoBody {
		*body = io.NopCloser(src)
		defer src.Close()
	}
	if err := write(dst); err != nil {
		abort()
		return err
	}
	return nil
}

func parseEndpoint(s string) (M.Socksaddr, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return M.Socksaddr{}, err
	}
	a, err := netip.ParseAddrPort("127.0.0.1:" + port)
	if err != nil {
		return M.Socksaddr{}, err
	}
	return M.ParseSocksaddrHostPort(strings.TrimSuffix(host, "."), a.Port()), nil
}
