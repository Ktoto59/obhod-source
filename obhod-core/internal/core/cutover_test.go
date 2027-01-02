// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"fmt"
	"sync"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
)

func TestRetiredIDsAfterRecovery(t *testing.T) {
	c := fixture()
	e, db := start(t, c)
	for i := 1; i <= 33; i++ {
		c.Base, c.Revision = c.Revision, fmt.Sprint(i)
		c.Nodes[0].Port++
		if r := e.Change("apply", wire(c), "", ""); r.Result != "applied" || r.Active != c.Revision {
			t.Fatal(i, r)
		}
	}
	e.Close()
	fresh, err := New(nil, db, false)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	c.Base = "33"
	c.Nodes[0].Port++
	for i := 1; i <= 32; i++ {
		c.Revision = fmt.Sprint(i)
		r := fresh.Change("apply", wire(c), "", "")
		if r.Error == nil || r.Error.Code != "conflict" || r.Active != "33" || db.count != 34 {
			t.Fatal(i, r, db.count)
		}
	}
	// "a" has just aged out of the persisted window. CAS still applies.
	c.Revision, c.Base = "a", "32"
	if r := fresh.Change("apply", wire(c), "", ""); r.Error == nil || r.Error.Code != "conflict" {
		t.Fatal(r)
	}
	c.Base = "33"
	if r := fresh.Change("apply", wire(c), "", ""); r.Result != "applied" || db.count != 35 {
		t.Fatal(r, db.count)
	}
	if r := fresh.Change("apply", wire(c), "", ""); r.Result != "noop" || db.count != 35 {
		t.Fatal(r, db.count)
	}
}

type cutoverStore struct {
	*storage
	committed, resume chan struct{}
}

func (s *cutoverStore) Write(j persist.Journal) error {
	if err := s.storage.Write(j); err != nil {
		return err
	}
	close(s.committed)
	<-s.resume
	return nil
}

type cutoverNetwork struct {
	published, resume chan struct{}
}

func (n cutoverNetwork) Stage(_, _ *config.Config) (func() error, func() error, error) {
	return func() error {
		close(n.published)
		<-n.resume
		return nil
	}, nil, nil
}
func (n cutoverNetwork) Reconcile(*config.Config) error { return nil }

func TestCutoverBarriers(t *testing.T) {
	c := fixture()
	e, db := start(t, c)
	before := &cutoverStore{db, make(chan struct{}), make(chan struct{})}
	after := cutoverNetwork{make(chan struct{}), make(chan struct{})}
	e.store = before
	e.SetNetwork(after)
	releaseStore := sync.OnceFunc(func() { close(before.resume) })
	releaseNetwork := sync.OnceFunc(func() { close(after.resume) })
	defer releaseNetwork()
	defer releaseStore()
	c.Base, c.Revision = "a", "b"
	c.Groups[0].Selected = "B"
	done := make(chan Reply, 1)
	go func() { done <- e.Change("apply", wire(c), "", "") }()
	select {
	case <-before.committed:
	case r := <-done:
		t.Fatalf("missing durable commit: %+v", r)
	}
	if r := e.Status(false); r.Active != "a" || r.NetworkPending {
		t.Fatal(r)
	}
	a := flow(t, e, "lab.test:443", "tcp", "A")
	// Simulate a second process reopening only the durable record.
	fresh, err := New(nil, &storage{j: db.j}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	flow(t, fresh, "lab.test:443", "tcp", "B").Release()
	releaseStore()
	select {
	case <-after.published:
	case r := <-done:
		t.Fatalf("missing network publication: %+v", r)
	}
	if r := e.Status(false); r.Active != "b" || !r.NetworkPending || r.Old != 1 {
		t.Fatal(r)
	}
	b := flow(t, e, "lab.test:443", "tcp", "B")
	releaseNetwork()
	if r := <-done; r.Result != "applied" || r.Active != "b" || r.NetworkPending || r.TCP != 2 {
		t.Fatal(r)
	}
	if r := e.Change("apply", wire(c), "", ""); r.Result != "noop" || db.count != 2 {
		t.Fatal(r)
	}
	if a.Context.Err() != nil || b.Context.Err() != nil {
		t.Fatal("ordinary selection canceled a live lease")
	}
	a.Release()
	b.Release()
	if r := e.SettledStatus(true); r.TCP != 0 || r.Memory.OldGenerations != 0 || r.Memory.HeldOutbounds != 0 {
		t.Fatal(r)
	}
}
