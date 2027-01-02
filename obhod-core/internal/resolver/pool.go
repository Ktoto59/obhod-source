// SPDX-License-Identifier: GPL-3.0-or-later
package resolver

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const Delay = 350 * time.Millisecond
const Timeout = 4 * time.Second
const MaxPending = 64

var ErrBusy = errors.New("DNS admission exhausted")
var ErrFailed = errors.New("no valid DNS response")

type Exchange func(context.Context, *dns.Msg) (*dns.Msg, error)
type Pool struct {
	mode      string
	size      int
	preferred atomic.Uint32
	limit     chan struct{}
}

func NewPool(mode string, n int) *Pool {
	return &Pool{mode: mode, size: n, limit: make(chan struct{}, MaxPending)}
}

type result struct {
	i      int
	answer *dns.Msg
	err    error
}

func valid(q, r *dns.Msg) bool {
	if r == nil || !r.Response || r.Truncated || r.Id != q.Id || q.Opcode != r.Opcode || len(q.Question) != 1 || len(r.Question) != 1 {
		return false
	}
	a, b := q.Question[0], r.Question[0]
	return a.Qtype == b.Qtype && a.Qclass == b.Qclass && strings.EqualFold(a.Name, b.Name)
}

// A permit covers the winner and all outstanding losers. No sleeps or network
// activity happen under a lock. The first valid NOERROR or NXDOMAIN wins.
func (p *Pool) Query(parent context.Context, q *dns.Msg, send func(context.Context, int, *dns.Msg) (*dns.Msg, error)) (*dns.Msg, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if p.size < 1 || p.size > 4 {
		return nil, ErrFailed
	}
	select {
	case p.limit <- struct{}{}:
	default:
		return nil, ErrBusy
	}
	ctx, cancel := context.WithTimeout(parent, Timeout)
	results := make(chan result, p.size)
	pending, launched := 0, 0
	start := int(p.preferred.Load()) % p.size
	if p.mode == "fallback" {
		start = 0
	}
	launch := func() {
		i := (start + launched) % p.size
		launched++
		pending++
		copy := q.Copy()
		go func() { m, err := send(ctx, i, copy); results <- result{i, m, err} }()
	}
	defer func() {
		cancel()
		if pending == 0 {
			<-p.limit
			return
		}
		go func(n int) {
			for range n {
				<-results
			}
			<-p.limit
		}(pending)
	}()
	launch()
	if p.mode == "parallel" {
		for launched < p.size {
			launch()
		}
	}
	var timer *time.Timer
	var reserve <-chan time.Time
	if launched < p.size {
		timer = time.NewTimer(Delay)
		defer timer.Stop()
		reserve = timer.C
	}
	var failure *dns.Msg
	for pending > 0 {
		select {
		case <-ctx.Done():
			if parent.Err() != nil {
				return nil, parent.Err()
			}
			if failure != nil {
				return failure, nil
			}
			return nil, ctx.Err()
		case <-reserve:
			launch()
			if launched < p.size {
				timer.Reset(Delay)
			} else {
				reserve = nil
			}
		case x := <-results:
			pending--
			if x.err == nil && valid(q, x.answer) {
				if x.answer.Rcode == dns.RcodeSuccess || x.answer.Rcode == dns.RcodeNameError {
					p.preferred.Store(uint32(x.i))
					return x.answer, nil
				}
				if failure == nil || x.answer.Rcode == dns.RcodeRefused {
					failure = x.answer
				}
			}
			if launched < p.size {
				launch()
				if launched == p.size {
					reserve = nil
				}
			}
		}
	}
	if failure != nil {
		return failure, nil
	}
	return nil, ErrFailed
}
