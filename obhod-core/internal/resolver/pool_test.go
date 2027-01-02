// SPDX-License-Identifier: GPL-3.0-or-later
package resolver

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func question() *dns.Msg { return new(dns.Msg).SetQuestion("example.test.", dns.TypeA) }
func TestParallel(t *testing.T) {
	for count := 2; count <= 4; count++ {
		for _, code := range []int{dns.RcodeSuccess, dns.RcodeNameError} {
			p := NewPool("parallel", count)
			start := time.Now()
			answer, err := p.Query(t.Context(), question(), func(ctx context.Context, i int, q *dns.Msg) (*dns.Msg, error) {
				if i == 0 {
					return new(dns.Msg).SetRcode(q, dns.RcodeRefused), nil
				}
				if i == 1 {
					time.Sleep(10 * time.Millisecond)
					return new(dns.Msg).SetRcode(q, code), nil
				}
				<-ctx.Done()
				return nil, ctx.Err()
			})
			if err != nil || answer.Rcode != code || time.Since(start) > time.Second {
				t.Fatal(answer, err)
			}
		}
	}
}
func TestBalanced(t *testing.T) {
	p := NewPool("balanced", 3)
	start := time.Now()
	var second atomic.Int64
	r, err := p.Query(t.Context(), question(), func(ctx context.Context, i int, q *dns.Msg) (*dns.Msg, error) {
		if i == 1 {
			second.Store(time.Since(start).Milliseconds())
			return new(dns.Msg).SetReply(q), nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil || r == nil || second.Load() < 345 || second.Load() > 1100 || p.preferred.Load() != 1 {
		t.Fatal(err, second.Load())
	}
}
func TestProviderFailureAndTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("four second timeout")
	}
	p := NewPool("parallel", 2)
	start := time.Now()
	r, err := p.Query(t.Context(), question(), func(ctx context.Context, i int, q *dns.Msg) (*dns.Msg, error) {
		if i == 0 {
			return new(dns.Msg).SetRcode(q, dns.RcodeRefused), nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	elapsed := time.Since(start)
	if err != nil || r.Rcode != dns.RcodeRefused || elapsed < 3900*time.Millisecond || elapsed > 5500*time.Millisecond {
		t.Fatal(err, elapsed)
	}
}
func TestAdmission(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := NewPool("parallel", 2)
	var entered sync.WaitGroup
	entered.Add(MaxPending)
	var wg sync.WaitGroup
	release := make(chan struct{})
	for range MaxPending {
		wg.Go(func() {
			p.Query(parent, question(), func(ctx context.Context, i int, q *dns.Msg) (*dns.Msg, error) {
				if i == 0 {
					entered.Done()
				}
				<-ctx.Done()
				<-release
				return nil, ctx.Err()
			})
		})
	}
	entered.Wait()
	cancel()
	wg.Wait()
	if _, err := p.Query(t.Context(), question(), nil); !errors.Is(err, ErrBusy) {
		t.Error("released before losers exited")
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for len(p.limit) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(p.limit) != 0 {
		t.Fatal("permit leak")
	}
}
func TestWrongQuestion(t *testing.T) {
	p := NewPool("parallel", 2)
	_, err := p.Query(t.Context(), question(), func(ctx context.Context, i int, q *dns.Msg) (*dns.Msg, error) {
		r := new(dns.Msg).SetReply(q)
		if i == 0 {
			r.Id++
		} else {
			r.Question[0].Name = "other.test."
		}
		return r, nil
	})
	if !errors.Is(err, ErrFailed) {
		t.Error(err)
	}
}
