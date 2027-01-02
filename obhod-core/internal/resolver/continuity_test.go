// SPDX-License-Identifier: GPL-3.0-or-later
package resolver

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/miekg/dns"
	bolt "github.com/sagernet/bbolt"
	M "github.com/sagernet/sing/common/metadata"
)

func TestCacheDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(config.DNS{Mode: "single", TTL: 3, Cache: 2,
			Proxy: []config.Upstream{{Server: "192.0.2.2", Port: 53, Protocol: "tcp"}}}, nil)
		var calls atomic.Int32
		dial := func(context.Context, string, M.Socksaddr) (net.Conn, error) {
			client, server := net.Pipe()
			id := calls.Add(1)
			go func() {
				defer server.Close()
				wire, err := ReadFrame(server)
				if err != nil {
					t.Error(err)
					return
				}
				q := new(dns.Msg)
				if err := q.Unpack(wire); err != nil {
					t.Error(err)
					return
				}
				a := new(dns.Msg).SetReply(q)
				a.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name,
					Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 2}, A: net.IPv4(192, 0, 2, byte(id))}}
				data, err := a.Pack()
				if err != nil {
					t.Error(err)
					return
				}
				if err := WriteFrame(server, data); err != nil {
					t.Error(err)
				}
			}()
			return client, nil
		}
		check := func(want byte, ttl uint32) {
			t.Helper()
			q := question()
			a, err := s.Query(t.Context(), q, "node", dial)
			if err != nil || len(a.Answer) != 1 || a.Id != q.Id || calls.Load() != int32(want) {
				t.Fatal(a, err, calls.Load())
			}
			got := a.Answer[0].(*dns.A)
			if got.Hdr.Ttl != ttl || !got.A.Equal(net.IPv4(192, 0, 2, want)) {
				t.Fatal(got)
			}
			got.A[0] = 0 // callers cannot mutate a future cache hit
		}
		check(1, 2)
		time.Sleep(time.Second)
		check(1, 1)
		time.Sleep(time.Second)
		check(2, 2)
		s.Retire()
	})
}

func TestLoserPermits(t *testing.T) {
	for _, mode := range []string{"parallel", "balanced"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := NewPool(mode, 2)
				var losers, winners atomic.Int32
				hold := make(chan struct{})
				for range MaxPending {
					go func() {
						_, err := p.Query(t.Context(), question(), func(ctx context.Context, i int, q *dns.Msg) (*dns.Msg, error) {
							if i == 0 {
								<-ctx.Done()
								losers.Add(1)
								<-hold
								return nil, ctx.Err()
							}
							return new(dns.Msg).SetReply(q), nil
						})
						if err != nil {
							t.Error(err)
							return
						}
						winners.Add(1)
					}()
				}
				synctest.Wait()
				if mode == "balanced" {
					if winners.Load() != 0 {
						t.Error("reserve launched early")
					}
					time.Sleep(Delay)
					synctest.Wait()
				}
				if losers.Load() != MaxPending || winners.Load() != MaxPending || len(p.limit) != MaxPending {
					t.Error(losers.Load(), winners.Load(), len(p.limit))
				}
				if _, err := p.Query(t.Context(), question(), func(context.Context, int, *dns.Msg) (*dns.Msg, error) {
					return nil, ErrFailed
				}); !errors.Is(err, ErrBusy) {
					t.Error(err)
				}
				close(hold)
				synctest.Wait()
				if len(p.limit) != 0 {
					t.Error("unreleased permits")
				}
			})
		})
	}
}

func TestFakeCommitBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "addresses.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	first, err := db.Assign("first.test", false)
	if err != nil || first != address(1, false) {
		t.Fatal(first, err)
	}
	// Fail the reverse write with a deliberate pre-existing key. Neither
	// the allocator sequence nor the forward index may advance on failure.
	if err = db.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucket).Put(key(2), []byte("occupied.test"))
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Assign("second.test", false); !errors.Is(err, ErrFailed) {
		t.Fatal(err)
	}
	if err = db.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket)
		if b.Sequence() != 1 || b.Get([]byte("second.test")) != nil {
			return errors.New("partial assignment")
		}
		return b.Delete(key(2))
	}); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	fresh, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	for i, name := range []string{"first.test", "second.test"} {
		for _, ipv6 := range []bool{false, true} {
			addr, err := fresh.Assign(name, ipv6)
			if err != nil || addr != address(uint32(i+1), ipv6) {
				t.Fatal(addr, err)
			}
			if got, ok := fresh.Lookup(addr); !ok || got != name {
				t.Fatal(got, ok)
			}
		}
	}
}
