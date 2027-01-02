// SPDX-License-Identifier: GPL-3.0-or-later
package resolver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
	"github.com/miekg/dns"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func upstream(ctx context.Context, u config.Upstream, q *dns.Msg, dial transport.DialFunc) (*dns.Msg, error) {
	network := "tcp"
	if u.Protocol == "udp" {
		network = "udp"
	}
	dst := M.ParseSocksaddrHostPort(u.Server, u.Port)
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	c, err := dial(ctx, network, dst)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	raw := c
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		c.SetDeadline(deadline)
	}
	name := u.ServerName
	if name == "" {
		name = u.Server
	}
	if u.Protocol == "https" || u.Protocol == "tls" {
		secure := tls.Client(c, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12})
		if err = secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		c = secure
	}
	var data []byte
	switch u.Protocol {
	case "https":
		req, err := http.NewRequestWithContext(ctx, "POST", "https://"+net.JoinHostPort(name, portString(u.Port))+u.Path, bytes.NewReader(wire))
		if err != nil {
			return nil, err
		}
		req.Close = true
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		if err = req.Write(c); err != nil {
			return nil, err
		}
		resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(c, 98304)), req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 || !strings.EqualFold(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]), "application/dns-message") {
			return nil, ErrFailed
		}
		data, err = config.Read(resp.Body, 65535)
		if err != nil {
			return nil, err
		}
	case "udp":
		if _, err = c.Write(wire); err != nil {
			return nil, err
		}
		// Receive the full datagram even with EDNS. Keep only its actual
		// bytes for the decoder; no cached record can alias a pooled buffer.
		packet := buf.Get(65535)
		defer buf.Put(packet)
		n, err := c.Read(packet)
		if err != nil {
			return nil, err
		}
		data = bytes.Clone(packet[:n])
	default:
		if err = WriteFrame(c, wire); err != nil {
			return nil, err
		}
		data, err = ReadFrame(c)
		if err != nil {
			return nil, err
		}
	}
	r := new(dns.Msg)
	if err = r.Unpack(data); err != nil {
		return nil, err
	}
	return r, nil
}
func ReadFrame(c io.Reader) ([]byte, error) {
	var size uint16
	if err := binary.Read(c, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	if size < 12 {
		return nil, ErrFailed
	}
	data := make([]byte, size)
	_, err := io.ReadFull(c, data)
	return data, err
}
func WriteFrame(c io.Writer, data []byte) error {
	if len(data) > 65535 {
		return ErrFailed
	}
	b := make([]byte, len(data)+2)
	binary.BigEndian.PutUint16(b, uint16(len(data)))
	copy(b[2:], data)
	_, err := c.Write(b)
	return err
}
func portString(p uint16) string { return strconv.Itoa(int(p)) }
func ResolveVia(dial transport.DialFunc, query Exchange, v6 bool) transport.DialFunc {
	return func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
		if dst.IsIP() {
			return dial(ctx, network, dst)
		}
		kinds := []uint16{dns.TypeA}
		if v6 {
			kinds = append(kinds, dns.TypeAAAA)
		}
		for _, kind := range kinds {
			q := new(dns.Msg)
			q.SetQuestion(dns.Fqdn(dst.Fqdn), kind)
			r, err := query(ctx, q)
			if err != nil || r.Rcode != dns.RcodeSuccess {
				continue
			}
			for _, record := range r.Answer {
				var ip net.IP
				switch a := record.(type) {
				case *dns.A:
					ip = a.A
				case *dns.AAAA:
					if v6 {
						ip = a.AAAA
					}
				}
				if addr, ok := netip.AddrFromSlice(ip); ok && !addr.IsUnspecified() {
					return dial(ctx, network, M.SocksaddrFrom(addr.Unmap(), dst.Port))
				}
			}
		}
		return nil, ErrFailed
	}
}

type Service struct {
	cfg                      config.DNS
	plain                    transport.DialFunc
	direct, proxy, bootstrap *Pool
	mu                       sync.Mutex
	cache                    map[cacheKey]cacheEntry
}
type cacheKey struct {
	q   dns.Question
	via string
}
type cacheEntry struct {
	answer *dns.Msg
	until  time.Time
}

func New(d config.DNS, plain transport.DialFunc) *Service {
	return &Service{cfg: d, plain: plain, direct: NewPool(d.Mode, len(d.Direct)), proxy: NewPool(d.Mode, len(d.Proxy)), bootstrap: NewPool("balanced", len(d.Bootstrap)), cache: map[cacheKey]cacheEntry{}}
}

// A direct or WireGuard lease may outlive its routing tree. Retain only
// the dialer settings and drop all cached answers, including on a racing
// cache fill. Existing data streams continue uninterrupted.
func (s *Service) Retire() {
	s.mu.Lock()
	s.cache = nil
	s.mu.Unlock()
}

func (s *Service) Endpoint() transport.DialFunc {
	return s.BootstrapVia(s.plain)
}

// BootstrapVia resolves configured infrastructure names only. After bootstrap
// the actual connection always uses the supplied dialer.
func (s *Service) BootstrapVia(dial transport.DialFunc) transport.DialFunc {
	// A reused node must not retain an old generation's answer cache.
	servers, bootstrap, plain := s.cfg.Bootstrap, s.bootstrap, s.plain
	return ResolveVia(dial, func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
		return bootstrap.Query(ctx, q, func(ctx context.Context, i int, q *dns.Msg) (*dns.Msg, error) {
			return upstream(ctx, servers[i], q, plain)
		})
	}, s.cfg.IPv6)
}

// ViaTunnel sends target questions through this exact peer, including when
// the global routing policy would choose a different peer for other traffic.
func (s *Service) ViaTunnel(id string, dial transport.DialFunc, dual bool) transport.DialFunc {
	upstreamDial := s.BootstrapVia(dial)
	return ResolveVia(dial, func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
		return s.Query(ctx, q, id, upstreamDial)
	}, dual)
}
func (s *Service) Direct() transport.DialFunc {
	return ResolveVia(s.plain, func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) { return s.Query(ctx, q, "direct", nil) }, s.cfg.IPv6)
}
func (s *Service) Query(ctx context.Context, q *dns.Msg, via string, dial transport.DialFunc) (*dns.Msg, error) {
	if len(q.Question) != 1 {
		return nil, ErrFailed
	}
	pool, servers := s.proxy, s.cfg.Proxy
	if via == "direct" {
		pool, servers, dial = s.direct, s.cfg.Direct, s.Endpoint()
	} else if dial == nil {
		return nil, ErrFailed
	}
	key := cacheKey{q.Question[0], via}
	cacheable := s.cfg.Cache > 0 && len(q.Extra) == 0 && !q.CheckingDisabled && q.RecursionDesired
	if cacheable {
		s.mu.Lock()
		entry, ok := s.cache[key]
		s.mu.Unlock()
		if ok && time.Now().Before(entry.until) {
			msg := entry.answer.Copy()
			msg.Id = q.Id
			for _, rr := range msg.Answer {
				rr.Header().Ttl = uint32(max(int64(0), int64(time.Until(entry.until)/time.Second)))
			}
			return msg, nil
		}
	}
	r, err := pool.Query(ctx, q, func(ctx context.Context, i int, q *dns.Msg) (*dns.Msg, error) {
		return upstream(ctx, servers[i], q, dial)
	})
	if err != nil {
		return nil, err
	}
	if cacheable && r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0 && r.Len() < 4096 {
		ttl := s.cfg.TTL
		for _, rr := range r.Answer {
			ttl = min(ttl, rr.Header().Ttl)
		}
		if ttl > 0 {
			s.mu.Lock()
			if s.cache == nil {
				s.mu.Unlock()
				return r, nil
			}
			if len(s.cache) >= s.cfg.Cache {
				for k := range s.cache {
					delete(s.cache, k)
					break
				}
			}
			s.cache[key] = cacheEntry{r.Copy(), time.Now().Add(time.Duration(ttl) * time.Second)}
			s.mu.Unlock()
		}
	}
	return r, nil
}
