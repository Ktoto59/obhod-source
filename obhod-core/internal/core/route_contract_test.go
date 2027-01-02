// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/resolver"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
	"github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
)

// The DNS question contains no information about the future data port.
// Record the resolver actually contacted, then route the returned address.
func TestScopedDomainFirstFlow(t *testing.T) {
	for _, tc := range []struct {
		name, network               string
		ports                       []uint16
		wantDNS, wantWeb, wantOther string
		list, exception             bool
	}{
		{"unqualified", "", nil, "A", "A", "A", false, false},
		{"tcp", "tcp", nil, "A", "A", "direct", false, false},
		{"port", "", []uint16{443}, "A", "A", "direct", false, false},
		{"list", "tcp", []uint16{443}, "A", "A", "direct", true, false},
		{"earlier-direct", "tcp", []uint16{443}, "direct", "direct", "direct", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fixture()
			c.Mode, c.Final = "tun", "direct"
			c.Tun = &config.Tun{Name: "labtest", Addresses: []string{"172.19.0.1/30"}, Routes: []string{"0.0.0.0/0"}}
			up := []config.Upstream{{Protocol: "tcp", Server: "127.0.0.1", Port: 15053}}
			c.DNS = &config.DNS{FakePath: filepath.Join(t.TempDir(), "fake.db"), Direct: up, Proxy: up}
			rule := config.Rule{ID: "web", Network: tc.network, Ports: tc.ports, Domains: []string{"lab.test"}, Target: "main"}
			if tc.list {
				c.Lists = []config.List{{ID: "websites", Exact: []string{"www.lab.test"}}}
				rule.Domains, rule.Lists = nil, []string{"websites"}
			}
			c.Rules = []config.Rule{rule}
			if tc.exception {
				c.Rules = append([]config.Rule{{ID: "allow", Exact: []string{"www.lab.test"}, Target: "direct"}}, c.Rules...)
			}
			seen := make(chan string, 4)
			dial := func(id string) transport.DialFunc {
				return func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
					if network != "tcp" || dst.String() != "127.0.0.1:15053" {
						return nil, fmt.Errorf("unexpected endpoint")
					}
					seen <- id
					local, peer := net.Pipe()
					go func() {
						defer peer.Close()
						data, err := resolver.ReadFrame(peer)
						var query dns.Msg
						if err != nil || query.Unpack(data) != nil {
							return
						}
						answer := new(dns.Msg).SetReply(&query)
						answer.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "www.lab.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 37)}}
						wire, _ := answer.Pack()
						_ = resolver.WriteFrame(peer, wire)
					}()
					return local, nil
				}
			}
			e, err := NewWithDial(wire(c), &storage{}, false, dial("direct"))
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			e.current.Load().nodes["A"].Dial = dial("A")
			q := new(dns.Msg).SetQuestion("www.lab.test.", dns.TypeA)
			response := e.answer(t.Context(), q)
			if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 1 || len(seen) != 1 {
				t.Fatalf("DNS failed: %v", response.Rcode)
			}
			if got := <-seen; got != tc.wantDNS {
				t.Errorf("resolver exit %s, want %s", got, tc.wantDNS)
			}
			addr, ok := netip.AddrFromSlice(response.Answer[0].(*dns.A).A)
			if !ok {
				t.Fatal("missing A")
			}
			addr = addr.Unmap()
			for _, test := range []struct {
				network string
				port    uint16
				want    string
			}{{"tcp", 443, tc.wantWeb}, {"udp", 1234, tc.wantOther}} {
				f, err := e.Acquire(t.Context(), test.network, M.SocksaddrFrom(addr, test.port))
				if err != nil {
					t.Fatal(err)
				}
				if f.node.Spec.ID != test.want {
					t.Errorf("first %s/%d exit %s, want %s, synthetic %t", test.network, test.port, f.node.Spec.ID, test.want, resolver.InRange(addr))
				}
				f.Release()
			}
			if tc.wantWeb == "A" {
				c.Base, c.Revision, c.Groups[0].Selected = "a", "b", "B"
				if res := e.Change("apply", wire(c), "", ""); res.Result != "applied" {
					t.Fatal(res)
				}
				f, err := e.Acquire(t.Context(), "tcp", M.SocksaddrFrom(addr, 443))
				if err != nil {
					t.Fatal(err)
				}
				defer f.Release()
				if f.node.Spec.ID != "B" {
					t.Errorf("old DNS result routed via %s, want B", f.node.Spec.ID)
				}
			}
		})
	}
}
