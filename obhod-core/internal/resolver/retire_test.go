// SPDX-License-Identifier: GPL-3.0-or-later
package resolver

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
)

func TestNoCacheRefillAfterRetire(t *testing.T) {
	fixture := config.DNS{Mode: "single", Cache: 8, TTL: 60, Proxy: []config.Upstream{{Protocol: "tcp", Server: "192.0.2.1", Port: 53}}}
	s := New(fixture, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client, server := net.Pipe()
	defer server.Close()
	dial := func(context.Context, string, M.Socksaddr) (net.Conn, error) { return client, nil }
	finished := make(chan error, 1)
	go func() {
		_, err := s.Query(ctx, question(), "node", dial)
		finished <- err
	}()
	deadline, _ := ctx.Deadline()
	server.SetDeadline(deadline)
	raw, err := ReadFrame(server)
	if err != nil {
		t.Fatal(err)
	}
	request := new(dns.Msg)
	if err = request.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	s.Retire()
	reply := new(dns.Msg).SetReply(request)
	reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 3)}}
	raw, err = reply.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if err = WriteFrame(server, raw); err != nil {
		t.Fatal(err)
	}
	if err = <-finished; err != nil {
		t.Fatal(err)
	}
	if s.cache != nil {
		t.Fatal("late response retained by old DNS service")
	}
}
