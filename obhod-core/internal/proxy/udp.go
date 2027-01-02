// SPDX-License-Identifier: GPL-3.0-or-later
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

func (m *Mixed) associate(ctx context.Context, tcp net.Conn, r *bufio.Reader, requested M.Socksaddr) {
	n := m.associations.Add(1)
	defer m.associations.Add(-1)
	if int(n) > m.Engine.Config().Limits.UDP {
		socks5.WriteResponse(tcp, socks5.Response{ReplyCode: 1})
		return
	}
	src := M.SocksaddrFromNet(tcp.RemoteAddr()).Unwrap()
	local := M.SocksaddrFromNet(tcp.LocalAddr()).Unwrap()
	u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local.Addr, 0)))
	if err != nil {
		socks5.WriteResponse(tcp, socks5.Response{ReplyCode: 1})
		return
	}
	defer u.Close()
	if socks5.WriteResponse(tcp, socks5.Response{Bind: M.SocksaddrFromNet(u.LocalAddr())}) != nil {
		return
	}
	assoc, cancel := context.WithCancel(ctx)
	defer cancel()
	tcp.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() { io.Copy(io.Discard, r); cancel(); u.Close(); close(done) }()
	defer func() { tcp.Close(); <-done }()
	sessions := NewSessions(assoc, m.Engine)
	defer sessions.Close()
	data := make([]byte, 65535)
	var bound netip.AddrPort
	for {
		n, peer, err := u.ReadFromUDPAddrPort(data)
		if err != nil {
			return
		}
		if peer.Addr().Unmap() != src.Addr || bound.IsValid() && bound != peer {
			continue
		}
		if requested.Port != 0 && !requested.Addr.IsUnspecified() && requested.Addr == src.Addr && peer.Port() != requested.Port {
			continue
		}
		dst, body, ok := parsePacket(data[:n])
		if !ok {
			continue
		}
		bound = peer
		sessions.Send(dst, body, func(p []byte) error {
			var b bytes.Buffer
			b.Grow(3 + M.MaxSocksaddrLength + len(p))
			b.Write([]byte{0, 0, 0})
			if err := M.SocksaddrSerializer.WriteAddrPort(&b, dst); err != nil {
				return err
			}
			b.Write(p)
			_, err := u.WriteToUDPAddrPort(b.Bytes(), peer)
			return err
		})
	}
}
func parsePacket(raw []byte) (M.Socksaddr, []byte, bool) {
	if len(raw) < 4 || raw[0]|raw[1]|raw[2] != 0 {
		return M.Socksaddr{}, nil, false
	}
	r := bytes.NewReader(raw[3:])
	dst, err := M.SocksaddrSerializer.ReadAddrPort(r)
	if err != nil || !dst.IsValid() || dst.Port == 0 {
		return M.Socksaddr{}, nil, false
	}
	return dst.Unwrap(), raw[len(raw)-r.Len():], true
}

// Sessions has one sending owner. Each destination keeps its original outbound
// until idle expiry, explicit revocation or closure of the parent association.
type Sessions struct {
	ctx     context.Context
	cancel  context.CancelFunc
	engine  *core.Engine
	mu      sync.Mutex
	open    map[M.Socksaddr]net.Conn
	readers sync.WaitGroup
}

func NewSessions(ctx context.Context, e *core.Engine) *Sessions {
	child, cancel := context.WithCancel(ctx)
	return &Sessions{ctx: child, cancel: cancel, engine: e, open: map[M.Socksaddr]net.Conn{}}
}
func (s *Sessions) Close() { s.cancel(); s.readers.Wait() }
func (s *Sessions) Send(dst M.Socksaddr, data []byte, reply func([]byte) error) {
	s.mu.Lock()
	c := s.open[dst]
	s.mu.Unlock()
	if c == nil {
		f, err := s.engine.Acquire(s.ctx, "udp", dst)
		if err != nil {
			return
		}
		c, err = f.Dial()
		if err != nil {
			f.Release()
			return
		}
		c = &timed{Conn: c, idle: f.Idle, ctx: f.Context}
		s.mu.Lock()
		s.open[dst] = c
		s.mu.Unlock()
		s.readers.Go(func() {
			defer f.Release()
			defer c.Close()
			defer func() { s.mu.Lock(); delete(s.open, dst); s.mu.Unlock() }()
			stop := context.AfterFunc(f.Context, func() { c.Close() })
			defer stop()
			p := make([]byte, 65535)
			for {
				c.SetReadDeadline(time.Now().Add(f.Idle))
				n, err := c.Read(p)
				if err != nil {
					return
				}
				if f.Context.Err() != nil || reply(p[:n]) != nil {
					return
				}
			}
		})
	}
	if _, err := c.Write(data); err != nil {
		c.Close()
	}
}

type timed struct {
	net.Conn
	ctx  context.Context
	idle time.Duration
}

func (t *timed) Write(data []byte) (int, error) {
	// The cancellation callback may not have closed the socket yet.
	if err := t.ctx.Err(); err != nil {
		return 0, err
	}
	t.SetDeadline(time.Now().Add(t.idle))
	return t.Conn.Write(data)
}
