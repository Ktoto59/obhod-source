// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"bufio"
	"fmt"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func proxySample(t *testing.T, id string, count *atomic.Int32, failed *atomic.Bool) config.Node {
	return heldSample(t, id, count, failed, nil)
}
func heldSample(t *testing.T, id string, count *atomic.Int32, failed *atomic.Bool, gate <-chan struct{}) config.Node {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "probe.test:80" {
			t.Error("wrong probe")
			return
		}
		c, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(b, "HTTP/1.1 200 OK\r\n\r\n")
		b.Flush()
		req, err := http.ReadRequest(bufio.NewReader(b))
		if err != nil {
			return
		}
		req.Body.Close()
		if req.URL.Path != "/check" {
			t.Error("wrong path")
		}
		count.Add(1)
		if gate != nil {
			<-gate
		}
		if failed.Load() {
			fmt.Fprint(c, "HTTP/1.1 503 Error\r\nContent-Length: 0\r\n\r\n")
			return
		}
		fmt.Fprint(c, "HTTP/1.1 204 No Content\r\n\r\n")
	}))
	t.Cleanup(server.Close)
	return config.Node{ID: id, Type: "http", Server: "127.0.0.1", Port: netip.MustParseAddrPort(server.Listener.Addr().String()).Port()}
}

func awaitProbe(t *testing.T, condition func() bool) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for !condition() {
		if time.Now().After(until) {
			t.Fatal("probe did not advance")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestProbeAcrossRuleSaves(t *testing.T) {
	var count atomic.Int32
	gate := make(chan struct{})
	defer func() {
		if gate != nil {
			close(gate)
		}
	}()
	node := heldSample(t, "A", &count, new(atomic.Bool), gate)
	c := fixture()
	g := &c.Groups[0]
	g.Interval = "5m"
	g.URL = "http://probe.test/check"
	c.Nodes = nil
	for i := 0; i < 50; i++ {
		if i < 2 {
			node.ID = g.Members[i]
		} else {
			node.ID = fmt.Sprintf("N%02d", i)
			g.Members = append(g.Members, node.ID)
		}
		c.Nodes = append(c.Nodes, node)
	}
	e, _ := start(t, c)
	awaitProbe(t, func() bool { return count.Load() >= 4 })
	for i := 0; i < 20; i++ {
		c.Base = c.Revision
		c.Revision = fmt.Sprintf("saved%d", i)
		c.Rules[0].Domains = []string{fmt.Sprintf("save%d.test", i)}
		if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" {
			t.Fatal(r)
		}
	}
	close(gate)
	gate = nil
	awaitProbe(t, func() bool { return e.Status(false).Groups["main"].Checked != "" })
	status := e.Status(true)
	if n := count.Load(); n != 50 || len(status.Groups["main"].Delay) != 50 || status.Memory.ProbeTimers != 1 {
		t.Fatalf("expected one complete wave for the unchanged group, got %d requests", n)
	}
}

func TestProbeCancelsRetiredGroup(t *testing.T) {
	var a, b atomic.Int32
	gate := make(chan struct{})
	defer close(gate)
	c := fixture()
	c.Nodes = []config.Node{heldSample(t, "A", &a, new(atomic.Bool), gate), proxySample(t, "B", &b, new(atomic.Bool))}
	g := &c.Groups[0]
	g.Interval = "5m"
	g.URL = "http://probe.test/check"
	e, _ := start(t, c)
	awaitProbe(t, func() bool { return a.Load() == 1 && b.Load() == 1 })
	c.Revision, c.Base = "b", "a"
	c.Nodes = c.Nodes[1:]
	g.Members, g.Selected = []string{"B"}, "B"
	c.Revoke = []string{"A"}
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" {
		t.Fatal(r)
	}
	awaitProbe(t, func() bool { return e.Status(false).Groups["main"].Checked != "" })
	info := e.Status(false).Groups["main"]
	if len(info.Delay) != 1 || info.Delay["B"] <= 0 || info.Selected != "B" || a.Load() != 1 || b.Load() != 2 {
		t.Fatal("retired probe result contaminated the replacement", info)
	}
}
func TestProbeShutdown(t *testing.T) {
	var count atomic.Int32
	gate := make(chan struct{})
	defer close(gate)
	c := fixture()
	c.Nodes = []config.Node{heldSample(t, "A", &count, new(atomic.Bool), gate), heldSample(t, "B", &count, new(atomic.Bool), gate)}
	c.Groups[0].Interval = "5m"
	c.Groups[0].URL = "http://probe.test/check"
	e, _ := start(t, c)
	awaitProbe(t, func() bool { return count.Load() == 2 })
	stopped := make(chan struct{})
	go func() { e.Close(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("waiting for HTTP deadline on shutdown")
	}
	if e.probeTimers.Load() != 0 || e.checking != nil || count.Load() != 2 {
		t.Fatal("a probe survived shutdown")
	}
}

func TestProbeDeadlines(t *testing.T) {
	now := time.Now()
	cfg := &config.Config{Groups: []config.Group{{ID: "manual"}, {ID: "later"}, {ID: "first"}}}
	s := &snapshot{cfg: cfg, selected: map[string]*choice{
		"manual": {},
		"later":  {interval: time.Minute, next: now.Add(-time.Second)},
		"first":  {interval: time.Minute, next: now.Add(-time.Minute)},
	}}
	for _, id := range []string{"first", "later"} {
		g, v, wait := nextProbe(s)
		if g.ID != id || v != s.selected[id] || wait != 0 {
			t.Fatal("wrong deadline", g.ID, wait)
		}
		v.next = now.Add(time.Minute)
	}
	if _, v, wait := nextProbe(s); v != nil || wait <= 0 || wait > time.Minute {
		t.Fatal("scheduler did not sleep")
	}
}

func TestFailover(t *testing.T) {
	var count atomic.Int32
	var a, b atomic.Bool
	a.Store(true)
	c := fixture()
	c.Nodes = []config.Node{proxySample(t, "A", &count, &a), proxySample(t, "B", &count, &b)}
	g := &c.Groups[0]
	g.Interval = "5m"
	g.URL = "http://probe.test/check"
	g.Tolerance = 80
	if r := Validate(wire(c)); r.Error != nil || count.Load() != 0 {
		t.Fatal(r)
	}
	e, _ := start(t, c)
	wait := func(id string, n int32) {
		until := time.Now().Add(3 * time.Second)
		for time.Now().Before(until) {
			s := e.Status(false).Groups["main"]
			if s.Checked != "" && s.Selected == id && count.Load() == n {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("did not select %s, count %d, status %+v", id, count.Load(), e.Status(false).Groups["main"])
	}
	wait("B", 2)
	old := flow(t, e, "lab.test:80", "tcp", "B")
	a.Store(false)
	b.Store(true)
	c.Revision = "b"
	c.Base = "a"
	g.Interval = "10m"
	if r := e.Change("plan", wire(c), "", ""); r.Result != "planned" || count.Load() != 2 {
		t.Fatal(r)
	}
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" {
		t.Fatal(r)
	}
	wait("A", 4)
	flow(t, e, "lab.test:80", "tcp", "A")
	if old.Context.Err() != nil {
		t.Fatal("old flow interrupted")
	}
	c.Revision = "c"
	c.Base = "b"
	if r := e.Change("apply", wire(c), "", ""); r.Result != "noop" || count.Load() != 4 {
		t.Fatal(r)
	}
	g.Interval = "1ms"
	if r := e.Change("apply", wire(c), "", ""); r.Error == nil || r.Active != "b" {
		t.Fatal(r)
	}
	g.Interval = "10m"
	choice := e.current.Load().selected["main"]
	for i := 0; i < 100; i++ {
		c.Base = e.Config().Revision
		c.Revision = fmt.Sprintf("rule%d", i)
		c.Rules[0].Domains = []string{fmt.Sprintf("rule%d.test", i)}
		if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" || r.Groups["main"].Checked == "" || e.current.Load().selected["main"] != choice {
			t.Fatal("unrelated save discarded probe state", r)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if count.Load() != 4 {
		t.Fatalf("unrelated saves triggered %d extra checks", count.Load()-4)
	}
}
