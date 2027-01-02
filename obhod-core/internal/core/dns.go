// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"context"
	"net"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/owner"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/resolver"
	"github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
)

func reply(q *dns.Msg, code int) *dns.Msg {
	r := new(dns.Msg)
	r.SetRcode(q, code)
	r.RecursionAvailable = true
	return r
}
func eligible(r *dns.Msg, kind uint16) bool {
	for _, rr := range r.Answer {
		var ip net.IP
		switch v := rr.(type) {
		case *dns.A:
			if kind == dns.TypeA {
				ip = v.A
			}
		case *dns.AAAA:
			if kind == dns.TypeAAAA {
				ip = v.AAAA
			}
		}
		if ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() {
			return true
		}
	}
	return false
}
func (e *Engine) answer(ctx context.Context, q *dns.Msg) *dns.Msg {
	if q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 || q.Question[0].Qclass != dns.ClassINET {
		return reply(q, dns.RcodeFormatError)
	}
	s := e.current.Load()
	name := config.Domain(q.Question[0].Name)
	if s.resolver == nil || !config.ValidDomain(name) {
		return reply(q, dns.RcodeRefused)
	}
	var process string
	if s.apps {
		process = owner.From(ctx)
	}
	decision := s.route("udp", M.Socksaddr{Fqdn: name, Port: 53}, process, true)
	out := decision.out
	if out == nil || out.Spec.Disabled {
		return reply(q, dns.RcodeRefused)
	}
	e.live.Lock()
	if e.closed || e.current.Load() != s {
		e.live.Unlock()
		return reply(q, dns.RcodeServerFailure)
	}
	out.refs.Add(1)
	e.live.Unlock()
	defer out.release()
	ctx, cancel := context.WithTimeout(ctx, resolver.Timeout)
	defer cancel()
	stop := context.AfterFunc(s.dnsContext, cancel)
	defer stop()
	kind := q.Question[0].Qtype
	cfg := s.cfg.DNS
	selected := out.Spec.ID != "direct"
	// Existing LuCI diagnostic sentinel. It has no public DNS dependency.
	sentinel := name == "fakeip-check.obhod.example.com" && s.cfg.Tun != nil && s.cfg.Tun.Selective
	synthetic := (selected || sentinel || decision.keepName) && e.fake != nil
	if synthetic && (kind == dns.TypeHTTPS || kind == dns.TypeSVCB || kind == dns.TypeAAAA && !cfg.IPv6) {
		return reply(q, dns.RcodeSuccess)
	}
	var ans *dns.Msg
	var err error
	if sentinel {
		ans = reply(q, dns.RcodeSuccess)
	} else {
		dial := out.Dial
		if out.Spec.WireGuard != nil {
			dial = s.resolver.BootstrapVia(dial)
		}
		ans, err = s.resolver.Query(ctx, q, out.Spec.ID, dial)
	}
	if err != nil || ctx.Err() != nil || e.current.Load() != s {
		return reply(q, dns.RcodeServerFailure)
	}
	if ans.Rcode != dns.RcodeSuccess {
		return ans
	}
	if synthetic && (kind == dns.TypeA || kind == dns.TypeAAAA) && (sentinel || eligible(ans, kind)) {
		addr, err := e.fake.Assign(name, kind == dns.TypeAAAA)
		if err != nil || e.current.Load() != s {
			return reply(q, dns.RcodeServerFailure)
		}
		r := reply(q, dns.RcodeSuccess)
		h := dns.RR_Header{Name: q.Question[0].Name, Rrtype: kind, Class: dns.ClassINET, Ttl: cfg.TTL}
		if kind == dns.TypeA {
			r.Answer = []dns.RR{&dns.A{Hdr: h, A: addr.AsSlice()}}
		} else {
			r.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: addr.AsSlice()}}
		}
		return r
	}
	if selected {
		for _, rr := range ans.Answer {
			rr.Header().Ttl = min(rr.Header().Ttl, cfg.TTL)
		}
	}
	return ans
}
func (e *Engine) DNS(ctx context.Context, raw []byte, udp bool) ([]byte, error) {
	var msg dns.Msg
	if err := msg.Unpack(raw); err != nil {
		return nil, err
	}
	answer := e.answer(ctx, &msg)
	if udp {
		size := 512
		if edns := msg.IsEdns0(); edns != nil {
			size = min(1232, max(512, int(edns.UDPSize())))
		}
		answer.Truncate(size)
	}
	return answer.Pack()
}

// TCP DNS uses one response per connection; clients must not keep twelve
// answered streams parked until a long generic TCP inactivity timeout.
func (e *Engine) DNSStream(ctx context.Context, c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	query, err := resolver.ReadFrame(c)
	if err != nil {
		return
	}
	wire, err := e.DNS(ctx, query, false)
	if err != nil {
		return
	}
	resolver.WriteFrame(c, wire)
}
