// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
	M "github.com/sagernet/sing/common/metadata"
)

type GroupStatus struct {
	Selected  string         `json:"selected"`
	Delay     map[string]int `json:"delayMs,omitempty"`
	Checked   string         `json:"checked,omitempty"`
	CheckedAt int64          `json:"checkedAt,omitempty"`
}
type choice struct {
	initial  string
	interval time.Duration
	next     time.Time // read and written only by the single scheduler
	state    atomic.Pointer[GroupStatus]
}

func newChoice(g config.Group, path string, prev *snapshot) (*choice, error) {
	v := &choice{initial: g.Selected}
	status := &GroupStatus{Selected: g.Selected}
	if g.URL != "" || g.Interval != "" || g.Tolerance != 0 {
		if !probeURL(g.URL) {
			return nil, config.Invalid(path+".url", "HTTP(S) URL without credentials required")
		}
		interval, err := time.ParseDuration(g.Interval)
		if err != nil || interval < 10*time.Second || interval > 24*time.Hour {
			return nil, config.Invalid(path+".interval", "expected 10s to 24h")
		}
		if g.Tolerance < 0 || g.Tolerance > 60000 {
			return nil, config.Invalid(path+".tolerance", "out of range")
		}
		v.interval = interval
		if prev != nil {
			if old := prev.selected[g.ID]; old != nil && old.initial == g.Selected && old.interval != 0 {
				id := old.state.Load().Selected
				if slices.Contains(g.Members, id) {
					status.Selected = id
				}
			}
		}
	}
	v.state.Store(status)
	return v, nil
}
func probeURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && len(raw) <= 2048 && (u.Scheme == "https" || u.Scheme == "http") && u.User == nil && u.Fragment == "" && config.ValidHost(u.Hostname())
}

// Every sample uses a new connection through the candidate. Never use the
// system HTTP proxy, follow redirects or fall back to a direct transport.
func probe(ctx context.Context, endpoint string, dial transport.DialFunc) int {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dial(ctx, "tcp", M.ParseSocksaddr(addr))
	}}
	defer h.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return -1
	}
	start := time.Now()
	resp, err := h.RoundTrip(req)
	if err != nil {
		return -1
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return -1
	}
	return max(1, int(time.Since(start).Milliseconds()))
}

// Identity is shared only when the entire group, its member resources
// and DNS are unchanged. A wave must not pin a superseded routing tree.
type probeRun struct {
	id     string
	choice *choice
	cancel context.CancelFunc
}

func (p *probeRun) cancelUnless(next *snapshot) {
	if p != nil && (next == nil || next.selected[p.id] != p.choice) {
		p.cancel()
	}
}

// Return a single job. Re-read the current generation between groups and
// prefer the oldest deadline, including when a check takes a long time.
func nextProbe(s *snapshot) (config.Group, *choice, time.Duration) {
	var group config.Group
	var first *choice
	for _, g := range s.cfg.Groups {
		v := s.selected[g.ID]
		if v.interval > 0 && (first == nil || v.next.Before(first.next)) {
			first, group = v, g
		}
	}
	if first == nil {
		return config.Group{}, nil, 24 * time.Hour
	}
	if wait := time.Until(first.next); wait > 0 {
		return config.Group{}, nil, wait
	}
	return group, first, 0
}

// One scheduler and one timer per engine. At most four probes in flight.
// Only confirmed snapshots can issue requests, never plan/validate.
func (e *Engine) schedule() {
	defer e.probes.Done()
	timer := time.NewTimer(0)
	e.probeTimers.Add(1)
	defer e.probeTimers.Add(-1)
	defer timer.Stop()
	for {
		select {
		case <-e.done:
			return
		case <-timer.C:
		case <-e.wake:
		}
		g, v, wait := nextProbe(e.current.Load())
		if v != nil && e.checkGroup(g, v) {
			v.next = time.Now().Add(v.interval)
		}
		timer.Reset(wait)
	}
}

func (e *Engine) checkGroup(g config.Group, v *choice) bool {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.live.Lock()
	if e.closed || e.current.Load().selected[g.ID] != v {
		e.live.Unlock()
		return false
	}
	e.checking = &probeRun{g.ID, v, cancel}
	e.live.Unlock()
	values := make([]int, len(g.Members))
	var workers sync.WaitGroup
	limit := make(chan struct{}, 4)
	for i, id := range g.Members {
		limit <- struct{}{}
		e.live.Lock()
		s := e.current.Load()
		if e.closed || s.selected[g.ID] != v {
			e.live.Unlock()
			break
		}
		n := s.nodes[id]
		n.refs.Add(1)
		dial := s.dataDialer(n)
		e.live.Unlock()
		workers.Go(func() {
			defer func() { <-limit }()
			defer n.release()
			values[i] = probe(ctx, g.URL, dial)
		})
	}
	workers.Wait()
	old := v.state.Load().Selected
	best := ""
	delays := make(map[string]int, len(values))
	for i, id := range g.Members {
		delays[id] = values[i]
		if values[i] >= 0 && (best == "" || delays[best] > values[i]) {
			best = id
		}
	}
	if best == "" || delays[old] >= 0 && delays[old] <= delays[best]+g.Tolerance {
		best = old
	}
	e.live.Lock()
	defer e.live.Unlock()
	e.checking = nil
	s := e.current.Load()
	if e.closed || s.selected[g.ID] != v {
		return false
	}
	if best != old {
		e.record(s, "info", "Проверка доступности выбрала другой узел группы.")
	} else if delays[best] < 0 {
		e.record(s, "warn", "Проверка доступности не получила успешного ответа.")
	}
	v.state.Store(&GroupStatus{Selected: best, Delay: delays, Checked: time.Now().UTC().Format(time.RFC3339Nano), CheckedAt: time.Now().Unix()})
	return true
}

func TestNode(raw []byte, endpoint string) Reply {
	if !probeURL(endpoint) {
		return Failure(config.Invalid("$.profile.routing.testUrl", "invalid probe URL"))
	}
	c, err := candidate(raw)
	if err != nil {
		return Failure(err)
	}
	if len(c.Nodes) != 1 || c.Nodes[0].Disabled {
		return Failure(config.Invalid("$.nodes", "one enabled node required"))
	}
	s, _, err := prepare(c, nil, transport.Plain)
	if err != nil {
		return Failure(err)
	}
	defer s.release()
	ms := probe(context.Background(), endpoint, s.dataDialer(s.nodes[c.Nodes[0].ID]))
	if ms < 0 {
		return Failure(config.Fail("probe_failed", "$.nodes[0]", "connection or HTTP probe failed"))
	}
	return Reply{IPC: IPC, Result: "reachable", DurationUS: int64(ms) * 1000}
}
