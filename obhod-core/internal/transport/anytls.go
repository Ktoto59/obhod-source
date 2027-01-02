// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"context"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/anysession"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
)

// Each pool belongs to one immutable outbound. A stream uses an exclusive
// session until Close, so a new generation can never take a busy stream.
const maxIdleSessions = 4

type parked struct {
	session *anysession.Session
	since   time.Time
}
type anyPool struct {
	auth              *anysession.Auth
	interval, timeout time.Duration
	min               int
	mu                sync.Mutex
	closed            bool
	timer             *time.Timer
	idle              []parked
}

func newAnyTLS(n config.Node, path string, dial DialFunc) (*Outbound, error) {
	if n.TLS == nil {
		return nil, config.Invalid(path+".tls", "AnyTLS requires TLS")
	}
	if n.Password == "" {
		return nil, config.Invalid(path+".password", "password required")
	}
	p := &anyPool{auth: anysession.NewAuth(n.Password), interval: 30 * time.Second, timeout: 30 * time.Second}
	if opt := n.AnyTLS; opt != nil {
		if opt.MinIdle < 0 || opt.MinIdle > maxIdleSessions {
			return nil, config.Invalid(path+".anytls.minIdleSession", "must be 0 to 4")
		}
		p.min = opt.MinIdle
		for _, setting := range []struct {
			name, s string
			dst     *time.Duration
		}{
			{"idleSessionCheckInterval", opt.CheckInterval, &p.interval}, {"idleSessionTimeout", opt.IdleTimeout, &p.timeout},
		} {
			if setting.s == "" {
				continue
			}
			d, err := time.ParseDuration(setting.s)
			if err != nil || d < time.Second || d > 24*time.Hour {
				return nil, config.Invalid(path+".anytls."+setting.name, "expected 1s to 24h")
			}
			*setting.dst = d
		}
	}
	dest := M.ParseSocksaddrHostPort(n.Server, n.Port)
	return &Outbound{Spec: n, Close: p.close, Dial: func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
		if n.Disabled {
			return nil, ErrDenied
		}
		ctx, cancel := context.WithTimeout(ctx, Timeout)
		defer cancel()
		s, err := p.take()
		if err != nil {
			return nil, err
		}
		if s == nil {
			raw, err := dial(ctx, "tcp", dest)
			if err != nil {
				return nil, err
			}
			_, err = Handshake(ctx, raw, func(c net.Conn) (net.Conn, error) {
				tls, err := secure(ctx, c, n)
				if err != nil {
					return nil, err
				}
				s, err = p.auth.New(tls)
				return tls, err
			})
			if err != nil {
				if s != nil {
					s.Close()
				}
				return nil, err
			}
		}
		stop := context.AfterFunc(ctx, func() { s.Close() })
		conn, err := p.open(s, network, dst)
		if !stop() {
			err = ctx.Err()
		}
		if err != nil {
			s.Close()
			if conn != nil {
				conn.Close()
			}
			return nil, err
		}
		return conn, nil
	}}, nil
}

func (p *anyPool) open(s *anysession.Session, network string, dst M.Socksaddr) (net.Conn, error) {
	stream, err := s.OpenStream()
	if err != nil {
		return nil, err
	}
	target := dst
	if network == "udp" {
		target = uot.RequestDestination(uot.Version)
	}
	if err = M.SocksaddrSerializer.WriteAddrPort(stream, target); err != nil {
		return nil, err
	}
	var c net.Conn = stream
	if network == "udp" {
		c, err = (&uot.Client{Version: uot.Version}).DialConn(stream, true, dst)
		if err != nil {
			return nil, err
		}
	}
	return &anyStream{Conn: c, pool: p, session: s}, nil
}

type anyStream struct {
	net.Conn
	pool    *anyPool
	session *anysession.Session
	once    sync.Once
}

func (c *anyStream) Close() (err error) {
	c.once.Do(func() {
		err = c.Conn.Close()
		c.pool.put(c.session)
	})
	return
}
func (p *anyPool) take() (*anysession.Session, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, net.ErrClosed
	}
	for len(p.idle) > 0 {
		i := len(p.idle) - 1
		s := p.idle[i].session
		p.idle[i] = parked{}
		p.idle = p.idle[:i]
		if !s.IsClosed() {
			return s, nil
		}
	}
	return nil, nil
}

func (p *anyPool) put(s *anysession.Session) {
	p.mu.Lock()
	if p.closed || len(p.idle) >= maxIdleSessions || s.IsClosed() {
		p.mu.Unlock()
		s.Close()
		return
	}
	p.idle = append(p.idle, parked{s, time.Now()})
	if p.timer == nil {
		p.timer = time.AfterFunc(p.interval, p.expire)
	}
	p.mu.Unlock()
}

func (p *anyPool) expire() {
	p.mu.Lock()
	p.timer = nil
	now := time.Now()
	var retained, expired []parked
	for i := len(p.idle) - 1; i >= 0; i-- {
		v := p.idle[i]
		if v.session.IsClosed() || len(retained) >= p.min && now.Sub(v.since) >= p.timeout {
			expired = append(expired, v)
		} else {
			retained = append(retained, v)
		}
	}
	slices.Reverse(retained)
	p.idle = retained
	if len(p.idle) > 0 && !p.closed {
		p.timer = time.AfterFunc(p.interval, p.expire)
	}
	p.mu.Unlock()
	for _, v := range expired {
		v.session.Close()
	}
}

func (p *anyPool) close() {
	p.mu.Lock()
	p.closed = true
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	sessions := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, v := range sessions {
		v.session.Close()
	}
}
