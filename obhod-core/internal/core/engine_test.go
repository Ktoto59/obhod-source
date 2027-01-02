// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	M "github.com/sagernet/sing/common/metadata"
)

type storage struct {
	j      persist.Journal
	failed bool
	count  int
}

func (s *storage) Read() (persist.Journal, error) { return s.j, nil }
func (s *storage) Write(j persist.Journal) error {
	if s.failed {
		return errors.New("disk full")
	}
	s.j = j
	s.count++
	return nil
}
func fixture() config.Config {
	return config.Config{Schema: 1, Revision: "a", Listen: "127.0.0.1:30120", Final: "block",
		Nodes:  []config.Node{{ID: "A", Type: "socks5", Server: "127.0.0.1", Port: 11000, Username: "alice", Password: "initial"}, {ID: "B", Type: "socks5", Server: "127.0.0.1", Port: 11001}},
		Groups: []config.Group{{ID: "main", Members: []string{"A", "B"}, Selected: "A"}},
		Rules:  []config.Rule{{ID: "names", Domains: []string{"lab.test"}, Target: "main"}, {ID: "v6", CIDRs: []string{"2001:db8::/32"}, Target: "B"}}}
}
func wire(c config.Config) []byte {
	data, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}
	return data
}
func start(t *testing.T, c config.Config) (*Engine, *storage) {
	t.Helper()
	db := &storage{}
	e, err := New(wire(c), db, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	if err = e.CommitStart(); err != nil {
		t.Fatal(err)
	}
	return e, db
}
func flow(t *testing.T, e *Engine, dest, network, node string) *Lease {
	t.Helper()
	f, err := e.Acquire(t.Context(), network, M.ParseSocksaddr(dest))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Release)
	if f.node.Spec.ID != node {
		t.Errorf("got %s expected %s", f.node.Spec.ID, node)
	}
	return f
}
func TestRevisions(t *testing.T) {
	c := fixture()
	e, db := start(t, c)
	a := flow(t, e, "sub.LAB.test:80", "tcp", "A")
	v6 := flow(t, e, "[2001:db8::5]:8080", "tcp", "B")
	c.Base = "a"
	c.Revision = "b"
	c.Groups[0].Selected = "B"
	plan := e.Change("plan", wire(c), "", "")
	if plan.Active != "a" || db.count != 1 {
		t.Fatal(plan)
	}
	db.failed = true
	if r := e.Change("apply", wire(c), "", ""); r.Error == nil || r.Error.Code != "commit_failed" || e.Config().Revision != "a" {
		t.Fatal(r)
	}
	db.failed = false
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" || r.Old != 2 || a.Context.Err() != nil {
		t.Fatal(r)
	}
	if r := e.Change("apply", wire(c), "", ""); r.Result != "noop" || r.Generation != 2 || db.count != 2 {
		t.Fatal(r)
	}
	b := flow(t, e, "sub.lab.test:80", "tcp", "B")
	if v6.node != b.node {
		t.Fatal("unchanged outbound was replaced")
	}
	c.Base = "b"
	c.Revision = "c"
	c.Nodes[0].Password = "rotated-secret"
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" || a.Context.Err() != nil {
		t.Fatal(r)
	}
	if e.current.Load().nodes["A"] == a.node {
		t.Fatal("reused a stale connection pool")
	}
	serialized, _ := json.Marshal(e.Status(true))
	if strings.Contains(string(serialized), "rotated-secret") {
		t.Error("secret disclosed")
	}
	c.Base = "c"
	c.Revision = "d"
	c.Revoke = []string{"A"}
	c.Nodes[0].Disabled = true
	c.Groups[0].Members = []string{"B"}
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" || a.Context.Err() == nil || b.Context.Err() != nil {
		t.Fatal(r)
	}
	c.Base = "d"
	c.Revision = "e"
	c.Rules[0].Target = "block"
	c.Rules[0].Immediate = true
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" || b.Context.Err() == nil || v6.Context.Err() != nil {
		t.Fatal(r)
	}
}
func TestConcurrentBase(t *testing.T) {
	e, db := start(t, fixture())
	var wg sync.WaitGroup
	replies := make(chan Reply, 16)
	for i := range 16 {
		wg.Go(func() {
			c := fixture()
			c.Base = "a"
			c.Revision = fmt.Sprint(i)
			c.Nodes[0].Password = c.Revision
			replies <- e.Change("apply", wire(c), "", "")
		})
	}
	wg.Wait()
	close(replies)
	count := 0
	for r := range replies {
		if r.Result == "applied" {
			count++
		} else if r.Error == nil || r.Error.Code != "conflict" {
			t.Fatal(r)
		}
	}
	if count != 1 || db.count != 2 {
		t.Fatal(count, db.count)
	}
}
func TestFileReplacementAndRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.json")
	write := func(name string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"version":3,"rules":[{"domain_suffix":[%q]},{"domain":["exact.test"]},{"domain_suffix":["suffix.test"]}]}`, name)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("one.test")
	c := fixture()
	c.Lists = []config.List{{ID: "list", Path: path}}
	c.Rules = []config.Rule{{ID: "named", Target: "A", Lists: []string{"list"}}}
	e, db := start(t, c)
	flow(t, e, "one.test:443", "tcp", "A")
	flow(t, e, "sub.suffix.test:443", "tcp", "A")
	flow(t, e, "exact.test:443", "tcp", "A")
	write("two.test")
	c.Base = "a"
	c.Revision = "b"
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" {
		t.Fatal(r)
	}
	flow(t, e, "two.test:443", "tcp", "A")
	if _, err := e.Acquire(t.Context(), "tcp", M.ParseSocksaddr("one.test:443")); err == nil {
		t.Fatal("old list still active")
	}
	write("three.test")
	c.Revision = "c"
	c.Base = "b"
	c.Listen = "127.0.0.1:12000"
	if r := e.Change("apply", wire(c), "", ""); r.Result != "restart_required" || r.Active != "b" || r.Pending != "c" {
		t.Fatal(r)
	}
	e.Close()
	write("four.test")
	fresh, err := New(nil, db, false)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	flow(t, fresh, "two.test:443", "tcp", "A")
	if r := fresh.Status(false); strings.Join(r.PendingRestart, ",") != "listen" || r.Pending != "c" {
		t.Fatal(r)
	}
	if r := fresh.Change("apply", db.j.Pending, "", ""); r.Result != "restart_required" || db.count != 3 {
		t.Fatalf("pending retry: %+v writes=%d", r, db.count)
	}
	if r := fresh.Change("apply", wire(c), "", ""); r.Error == nil || r.Error.Code != "conflict" || strings.Join(r.PendingRestart, ",") != "listen" {
		t.Fatal(r)
	}
	restarted, err := New(nil, db, true)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if err = restarted.CommitStart(); err != nil {
		t.Fatal(err)
	}
	flow(t, restarted, "three.test:443", "tcp", "A")
	if r := restarted.Status(false); r.Active != "c" || r.Pending != "" || len(r.PendingRestart) != 0 {
		t.Fatal(r)
	}
}
func TestActivityIsBoundedAndRespectsLogLevel(t *testing.T) {
	c := fixture()
	e, _ := start(t, c)
	if len(e.Events(false)) != 0 {
		t.Fatal("info recorded with warn level")
	}
	c.LogLevel = "debug"
	c.Base, c.Revision = "a", "b"
	if r := e.Change("plan", wire(c), "", ""); r.Result != "planned" || len(e.Events(false)) != 0 {
		t.Fatal(r)
	}
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" || r.LogLevel != "debug" {
		t.Fatal(r)
	}
	for range 2 * eventCapacity {
		flow(t, e, "non-secret.lab.test:443", "tcp", "A").Release()
	}
	events := e.Events(false)
	if len(events) != eventCapacity || events[0].Sequence != eventCapacity+2 || events[len(events)-1].Generation != 2 {
		t.Fatal("missing or misordered activity")
	}
	serialized, _ := json.Marshal(events)
	for _, secret := range []string{"alice", "initial", "lab.test", "127.0.0.1"} {
		if strings.Contains(string(serialized), secret) {
			t.Fatal("credential or endpoint in log")
		}
	}
	e.Events(true)
	c.Base, c.Revision, c.LogLevel = "b", "c", "error"
	if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" || len(e.Events(false)) != 0 {
		t.Fatal(r)
	}
	e.Reject(errors.New("sensitive string"))
	if ev := e.Events(false); len(ev) != 1 || ev[0].Sequence != events[len(events)-1].Sequence+1 || ev[0].Level != "error" || strings.Contains(ev[0].Message, "sensitive") {
		t.Fatal(ev)
	}
}
func TestLimits(t *testing.T) {
	c := fixture()
	c.Limits = config.Limits{TCP: 1, UDP: 1, UDPIdle: 30}
	e, _ := start(t, c)
	f := flow(t, e, "lab.test:53", "udp", "A")
	if f.Idle != 10*time.Second {
		t.Fatal(f.Idle)
	}
	if _, err := e.Acquire(t.Context(), "udp", M.ParseSocksaddr("lab.test:3478")); err == nil {
		t.Fatal("UDP limit ignored")
	}
	f.Release()
	stun := flow(t, e, "lab.test:3478", "udp", "A")
	if stun.Idle != 30*time.Second {
		t.Fatal(stun.Idle)
	}
	c.Base = "a"
	c.Revision = "b"
	c.Limits.MemoryMiB = 8
	for i := range 10000 {
		c.Rules[0].Domains = append(c.Rules[0].Domains, fmt.Sprintf("%d.large.test", i))
	}
	if r := e.Change("apply", wire(c), "", ""); r.Error == nil || r.Error.Code != "resource_limit" || r.Active != "a" || stun.Context.Err() != nil {
		t.Fatal(r)
	}
}
func TestRejectInvalid(t *testing.T) {
	for _, mutate := range []func(*config.Config){
		func(c *config.Config) { c.Groups[0].Members = []string{"main"}; c.Groups[0].Selected = "main" },
		func(c *config.Config) { c.Nodes[1].ID = "A" },
		func(c *config.Config) { c.Nodes[0].Type = "invalid" },
		func(c *config.Config) { c.Rules[0].Domains = []string{""} },
		func(c *config.Config) { c.Rules[0].Ports = []uint16{443, 443} },
		func(c *config.Config) { c.Rules[0].Ports = []uint16{0} },
		func(c *config.Config) { c.Groups[0].Selected = "removed" },
		func(c *config.Config) { c.Rules[0].CIDRs = []string{"192.0.2.0/33"} },
		func(c *config.Config) { c.Listen = "0.0.0.0:1080" },
	} {
		c := fixture()
		mutate(&c)
		if r := Validate(wire(c)); r.Error == nil {
			t.Error("invalid config accepted")
		}
	}
}
func TestApplyUnderLoad(t *testing.T) {
	e, _ := start(t, fixture())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for ctx.Err() == nil {
				f, err := e.Acquire(ctx, "tcp", M.ParseSocksaddr("lab.test:80"))
				if err != nil {
					t.Error(err)
					return
				}
				if (f.node.Spec.ID == "A") != (f.gen%2 == 1) {
					t.Error("mixed generation")
				}
				f.Release()
			}
		})
	}
	base := "a"
	for i := range 100 {
		c := fixture()
		c.Base = base
		c.Revision = fmt.Sprint(i)
		base = c.Revision
		if i%2 == 0 {
			c.Groups[0].Selected = "B"
		}
		if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" {
			t.Fatal(r)
		}
	}
	cancel()
	wg.Wait()
	if r := e.Status(false); r.Old != 0 || r.TCP != 0 || r.Generation != 101 {
		t.Fatal(r)
	}
}
