// SPDX-License-Identifier: GPL-3.0-or-later

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/resolver"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
	"github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
)

// Hold a reply across a mixed edit. A pending edit must leave the active DNS
// context alive. An actual switch must reject a reply from the retired route.
func TestDNSAcrossPendingAndPublishedEdits(t *testing.T) {
	for _, pending := range []bool{true, false} {
		name := "publish"
		if pending {
			name = "pending"
		}
		t.Run(name, func(t *testing.T) {
			c := fixture()
			c.Final, c.Mode = "direct", "tun"
			c.Groups[0].Selected = "B"
			c.Tun = &config.Tun{Name: "labtest", Interfaces: []string{"br-lab"}, Selective: true, StrictDNS: true,
				Addresses: []string{"172.19.0.1/30"}, Routes: []string{"0.0.0.0/0"}}
			servers := []config.Upstream{{Protocol: "tcp", Server: "127.0.0.1", Port: 15053}}
			c.DNS = &config.DNS{FakePath: filepath.Join(t.TempDir(), "db"), Direct: servers, Proxy: servers}
			ready := make(chan struct{})
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			var handlers sync.WaitGroup
			defer handlers.Wait()
			defer unblock()
			via := make(chan string, 4)
			dial := func(node string) transport.DialFunc {
				return func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
					if network != "tcp" || dst.String() != "127.0.0.1:15053" {
						return nil, errors.New("unexpected resolver")
					}
					client, server := net.Pipe()
					handlers.Go(func() {
						defer server.Close()
						b, err := resolver.ReadFrame(server)
						var q dns.Msg
						if err != nil || q.Unpack(b) != nil || len(q.Question) != 1 {
							return
						}
						via <- node
						if q.Question[0].Name == "held.lab.test." {
							close(ready)
							<-release
						}
						reply := new(dns.Msg).SetReply(&q)
						reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name,
							Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 37)}}
						wire, err := reply.Pack()
						if err == nil {
							// Closing the connection is expected on actual publication.
							_ = resolver.WriteFrame(server, wire)
						}
					})
					return client, nil
				}
			}
			e, err := NewWithDial(wire(c), &storage{}, false, dial("direct"))
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			if err = e.CommitStart(); err != nil {
				t.Fatal(err)
			}
			initial := e.current.Load()
			for _, node := range []string{"A", "B"} {
				initial.nodes[node].Dial = dial(node)
			}
			ask := func(label string) *dns.Msg {
				return e.answer(t.Context(), new(dns.Msg).SetQuestion(label+".lab.test.", dns.TypeA))
			}
			held := make(chan *dns.Msg, 1)
			go func() { held <- ask("held") }()
			select {
			case <-ready:
			case <-time.After(2 * time.Second):
				t.Fatal("request did not reach resolver")
			}
			if got := <-via; got != "B" {
				t.Fatal("initial resolver", got)
			}
			c.Base, c.Revision = "a", "b"
			c.Groups[0].Selected = "A"
			c.Tun.StrictDNS = !pending
			r := e.Change("apply", wire(c), "", "")
			want := "A"
			if pending {
				want = "B"
				if r.Result != "restart_required" || r.Active != "a" || r.Saved != "b" || r.Pending != "b" ||
					!slices.Equal(r.PendingRestart, []string{"tun.strictDns"}) || e.current.Load() != initial || initial.dnsContext.Err() != nil {
					t.Fatal("pending edit affected active state", r)
				}
			} else if r.Result != "applied" || r.Active != "b" || r.Pending != "" || initial.dnsContext.Err() == nil {
				t.Fatal("route was not published", r)
			}
			first := ask("first")
			unblock()
			old := <-held
			if len(via) != 1 || <-via != want {
				t.Fatal("wrong first resolver", first.Rcode)
			}
			check := func(msg *dns.Msg) {
				t.Helper()
				if msg.Rcode != dns.RcodeSuccess || len(msg.Answer) != 1 {
					t.Fatal("missing DNS result", msg.Rcode)
				}
				a, ok := msg.Answer[0].(*dns.A)
				if !ok || !netip.MustParsePrefix("198.18.0.0/15").Contains(netip.MustParseAddr(a.A.String())) {
					t.Fatal("missing synthetic address")
				}
			}
			check(first)
			if pending {
				check(old)
			} else if old.Rcode != dns.RcodeServerFailure || len(old.Answer) != 0 {
				t.Fatal("accepted stale response")
			}
		})
	}
}
