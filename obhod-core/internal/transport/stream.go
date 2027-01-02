// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/coder/websocket"
	"github.com/sagernet/sing/common/buf"
	"golang.org/x/net/http2"
)

func validateStream(n config.Node, path string) error {
	t := n.Transport
	if n.Type != "vless" && n.Type != "trojan" || n.Flow != "" || n.TLS != nil && n.TLS.PublicKey != "" {
		return config.Unsupported(path)
	}
	switch t.Type {
	case "grpc", "ws", "http":
	default:
		return config.Unsupported(path + ".type")
	}
	if t.Host != "" {
		host := t.Host
		if h, p, err := net.SplitHostPort(host); err == nil {
			port, err := strconv.ParseUint(p, 10, 16)
			if err != nil || port == 0 {
				return config.Invalid(path+".host", "invalid port")
			}
			host = h
		}
		if !config.ValidHost(host) || strings.ContainsAny(t.Host, "\r\n /@?#") {
			return config.Invalid(path+".host", "invalid HTTP host")
		}
	}
	if len(t.Path) > 2048 || strings.ContainsAny(t.Path, "\r\n\x00#") {
		return config.Invalid(path+".path", "invalid path")
	}
	if t.Type != "grpc" {
		u, err := streamPath(t.Path)
		if err != nil || u.Host != "" || u.User != nil || u.IsAbs() {
			return config.Invalid(path+".path", "invalid request path")
		}
	}
	return nil
}

func protocols(n config.Node) []string {
	if n.Transport == nil {
		return nil
	}
	if n.Transport.Type == "ws" {
		return []string{"http/1.1"}
	}
	return []string{http2.NextProtoTLS}
}
func negotiated(n config.Node, s string) bool {
	if n.Transport.Type == "ws" {
		return s == "" || s == "http/1.1"
	}
	return s == http2.NextProtoTLS
}

func streamPath(path string) (*url.URL, error) {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return url.ParseRequestURI(path)
}

func dialStream(ctx context.Context, c net.Conn, n config.Node) (net.Conn, error) {
	c, err := secure(ctx, c, n)
	if err != nil {
		return nil, err
	}
	if n.Transport == nil {
		return c, nil
	}
	t := n.Transport
	host := t.Host
	authority := net.JoinHostPort(n.Server, strconv.Itoa(int(n.Port)))
	if t.Type == "grpc" {
		u := &url.URL{Scheme: "https", Host: authority, Path: "/" + t.Path + "/Tun", RawPath: "/" + url.PathEscape(t.Path) + "/Tun"}
		if host == "" {
			host = authority
			if n.TLS != nil {
				host = net.JoinHostPort(serverName(n), strconv.Itoa(int(n.Port)))
			}
		}
		return h2stream(c, u, host, true)
	}
	if t.Type == "http" && n.TLS == nil {
		return http1Tunnel(c, n, nil)
	}
	u, err := streamPath(t.Path)
	if err != nil {
		return nil, err
	}
	u.Host = authority
	if t.Type == "ws" {
		u.Scheme = "ws" // TLS, when configured, is already established above.
		return websocketStream(ctx, c, u, host)
	}
	u.Scheme = "https"
	if host == "" {
		host = "www.example.com"
	}
	return h2stream(c, u, host, false)
}

func http1Tunnel(c net.Conn, n config.Node, first []byte) (net.Conn, error) {
	u, err := streamPath(n.Transport.Path)
	if err != nil {
		return nil, err
	}
	host := n.Transport.Host
	if host == "" {
		host = n.Server
	}
	// The optional PUT body is just the protocol opener. Subsequent
	// traffic is a raw stream without HTTP chunk encoding.
	if _, err = fmt.Fprintf(c, "PUT %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n", u.RequestURI(), host, len(first)); err != nil {
		return nil, err
	}
	if len(first) != 0 {
		written, err := c.Write(first)
		if err != nil {
			return nil, err
		}
		if written != len(first) {
			return nil, io.ErrShortWrite
		}
	}
	limited := &io.LimitedReader{R: c, N: 32768}
	reader := bufio.NewReader(limited)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPut})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, ErrNetwork
	}
	if reader.Buffered() == 0 {
		return c, nil
	}
	return &buffered{c, io.MultiReader(io.LimitReader(reader, int64(reader.Buffered())), c)}, nil
}

type wsStream struct {
	net.Conn
	socket *websocket.Conn
	raw    net.Conn
}

func (s *wsStream) Close() error {
	s.socket.CloseNow()
	return s.Conn.Close()
}
func (s *wsStream) LocalAddr() net.Addr  { return s.raw.LocalAddr() }
func (s *wsStream) RemoteAddr() net.Addr { return s.raw.RemoteAddr() }

func websocketStream(ctx context.Context, c net.Conn, u *url.URL, host string) (net.Conn, error) {
	var once sync.Once
	// No system proxy, secondary dial, redirects, or new DNS lookups.
	rt := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 32768, DisableCompression: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			var v net.Conn
			once.Do(func() { v = c })
			if v == nil {
				return nil, ErrDenied
			}
			return v, nil
		}}
	client := &http.Client{Transport: rt, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrDenied }}
	ws, _, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{Host: host, HTTPClient: client})
	if err != nil {
		return nil, err
	}
	// The establishment context ends when Dial returns. Lease cancellation
	// closes the net.Conn itself, independently of that short-lived context.
	stream := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	ws.SetReadLimit(16 << 20)
	return &wsStream{stream, ws, c}, nil
}

// One HTTP/2 connection belongs to a single user stream. There is no
// transport-wide pool from which a rotated endpoint could borrow a socket.
type h2Conn struct {
	net.Conn
	client *http2.ClientConn
	ready  chan struct{}
	body   io.ReadCloser
	err    error
	writer *io.PipeWriter
	cancel context.CancelFunc
	close  sync.Once
}

func h2stream(c net.Conn, u *url.URL, host string, grpc bool) (net.Conn, error) {
	tr := &http2.Transport{DisableCompression: true, MaxHeaderListSize: 32768, ReadIdleTimeout: 45 * time.Second, PingTimeout: 10 * time.Second}
	cc, err := tr.NewClientConn(c)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	reader, writer := io.Pipe()
	h := &h2Conn{Conn: c, client: cc, ready: make(chan struct{}), writer: writer, cancel: cancel}
	request := (&http.Request{Method: http.MethodPut, Host: host, URL: u, Body: reader, Header: make(http.Header)}).WithContext(ctx)
	if grpc {
		request.Method = http.MethodPost
		request.Header.Set("content-type", "application/grpc")
		request.Header.Set("te", "trailers")
		request.Header.Set("user-agent", "grpc-go/1.48.0")
	}
	go func() {
		resp, err := cc.RoundTrip(request)
		if err == nil && resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			err = ErrNetwork
		}
		if err != nil {
			h.err = err
			reader.CloseWithError(err)
		} else {
			h.body = resp.Body
		}
		close(h.ready)
	}()
	if grpc {
		return &grpcStream{Conn: h, reader: bufio.NewReader(h)}, nil
	}
	return h, nil
}
func (c *h2Conn) Read(p []byte) (int, error) {
	<-c.ready
	if c.err != nil {
		return 0, c.err
	}
	return c.body.Read(p)
}
func (c *h2Conn) Write(p []byte) (int, error) { return c.writer.Write(p) }
func (c *h2Conn) CloseWrite() error           { return c.writer.Close() }
func (c *h2Conn) Close() error {
	c.close.Do(func() {
		c.cancel()
		c.writer.Close()
		c.client.Close()
		<-c.ready
		if c.body != nil {
			c.body.Close()
		}
	})
	return nil
}

type grpcStream struct {
	net.Conn
	reader *bufio.Reader
	left   int
}

var errFrame = errors.New("invalid gRPC data frame")

func (s *grpcStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for s.left == 0 {
		var header [6]byte
		if _, err := io.ReadFull(s.reader, header[:]); err != nil {
			return 0, err
		}
		size := binary.BigEndian.Uint32(header[1:5])
		if header[0] != 0 || header[5] != 10 || size < 2 || size > 4<<20 {
			return 0, errFrame
		}
		var encoded [5]byte
		for i := range encoded {
			v, err := s.reader.ReadByte()
			if err != nil {
				return 0, err
			}
			encoded[i] = v
			if v < 128 {
				length, n := binary.Uvarint(encoded[:i+1])
				if n < 1 || length+uint64(i+2) != uint64(size) {
					return 0, errFrame
				}
				s.left = int(length)
				break
			}
			if i == len(encoded)-1 {
				return 0, errFrame
			}
		}
	}
	n, err := s.reader.Read(p[:min(len(p), s.left)])
	s.left -= n
	return n, err
}
func (s *grpcStream) Write(p []byte) (int, error) {
	if len(p) > 4<<20-6 {
		return 0, io.ErrShortBuffer
	}
	packet := buf.NewSize(11 + len(p))
	defer packet.Release()
	header := packet.Extend(6)
	header[0], header[5] = 0, 10
	data := binary.AppendUvarint(nil, uint64(len(p)))
	binary.BigEndian.PutUint32(header[1:5], uint32(1+len(data)+len(p)))
	packet.Write(data)
	packet.Write(p)
	if _, err := s.Conn.Write(packet.Bytes()); err != nil {
		return 0, err
	}
	return len(p), nil
}
func (s *grpcStream) CloseWrite() error { return s.Conn.(*h2Conn).CloseWrite() }
