// SPDX-License-Identifier: GPL-3.0-or-later
package resolver

import (
	"context"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestTunnelResolution(t *testing.T) {
	// Use in-memory sockets: only the configured DNS host may use bootstrap,
	// even when the tunnel DNS fails. Each hop must see the specified peer.
	var bootstrap, queries, targets atomic.Int32
	var fail atomic.Bool
	server := func(dst M.Socksaddr, qname, ip string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			b.SetDeadline(time.Now().Add(time.Second))
			data, e := ReadFrame(b)
			q := new(dns.Msg)
			if e != nil || q.Unpack(data) != nil || len(q.Question) != 1 || q.Question[0].Name != qname {
				t.Error("unexpected question for", dst)
				return
			}
			r := new(dns.Msg).SetReply(q)
			if ip == "" {
				r.Rcode = dns.RcodeServerFailure
			} else {
				r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 25}, A: net.ParseIP(ip).To4()}}
			}
			data, _ = r.Pack()
			WriteFrame(b, data)
		}()
		return a, nil
	}
	cfg := config.DNS{Bootstrap: []config.Upstream{{Protocol: "tcp", Server: "192.0.2.1", Port: 53}}, Proxy: []config.Upstream{{Protocol: "tcp", Server: "dns.test", Port: 53}}}
	s := New(cfg, func(_ context.Context, _ string, dst M.Socksaddr) (net.Conn, error) {
		bootstrap.Add(1)
		if dst.String() != "192.0.2.1:53" {
			t.Error("bootstrap leak", dst)
			return nil, ErrFailed
		}
		return server(dst, "dns.test.", "10.66.0.53")
	})
	dial := s.ViaTunnel("A", func(_ context.Context, _ string, dst M.Socksaddr) (net.Conn, error) {
		switch dst.String() {
		case "10.66.0.53:53":
			queries.Add(1)
			ip := "10.66.0.88"
			if fail.Load() {
				ip = ""
			}
			return server(dst, "private.test.", ip)
		case "10.66.0.88:8080":
			targets.Add(1)
			a, b := net.Pipe()
			b.Close()
			return a, nil
		default:
			t.Error("unexpected protected target", dst)
			return nil, ErrFailed
		}
	}, false)
	dst := M.ParseSocksaddr("private.test:8080")
	c, err := dial(t.Context(), "tcp", dst)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	fail.Store(true)
	if _, err = dial(t.Context(), "tcp", dst); err == nil {
		t.Fatal("unexpected fallback")
	}
	if bootstrap.Load() != 2 || queries.Load() != 2 || targets.Load() != 1 {
		t.Fatal("invalid hop count")
	}
}
