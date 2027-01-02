// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"sync"
	"testing"
)

func TestSavedCASAndRetry(t *testing.T) {
	c := fixture()
	e, db := start(t, c)
	c.Base, c.Revision = "a", "b"
	c.Listen = "127.0.0.1:22003"
	c.Groups[0].Selected = "B"
	if r := e.Change("apply", wire(c), "", ""); r.Result != "restart_required" || r.Saved != "b" || r.Active != "a" || r.Pending != "b" {
		t.Fatal(r)
	}
	if r := e.Change("apply", wire(c), "", ""); r.Result != "restart_required" || db.count != 2 {
		t.Fatal(r)
	}
	c.Base, c.Revision = "b", "b2"
	if r := e.Change("apply", wire(c), "", ""); r.Result != "noop" || r.Pending != "b" || db.count != 2 {
		t.Fatal(r)
	}
	delayed := fixture()
	delayed.Base, delayed.Revision = "a", "late"
	delayed.Nodes[0].Password = "other"
	if r := e.Change("apply", wire(delayed), "", ""); r.Error == nil || r.Error.Code != "conflict" || r.Pending != "b" {
		t.Fatal(r)
	}
	e.Close()
	fresh, err := New(nil, db, false)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if r := fresh.Change("apply", wire(c), "", ""); r.Result != "noop" || r.Pending != "b" || db.count != 2 {
		t.Fatal(r)
	}
	for _, result := range []string{"discarded", "noop"} {
		if r := fresh.Change("discard", nil, "a", "b"); r.Result != result || r.Pending != "" || db.count != 3 {
			t.Fatal(r)
		}
	}
	delayed.Revision = "b"
	if r := fresh.Change("apply", wire(delayed), "", ""); r.Error == nil || r.Error.Code != "conflict" {
		t.Fatal(r)
	}
	delayed.Revision = "c"
	if r := fresh.Change("apply", wire(delayed), "", ""); r.Active != "c" {
		t.Fatal(r)
	}
	if r := fresh.Change("rollback", nil, "c", "d"); r.Result != "applied" || r.Active != "d" {
		t.Fatal(r)
	}
	again, err := New(nil, db, false)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if r := again.Change("rollback", nil, "c", "d"); r.Result != "noop" || r.Active != "d" || db.count != 5 {
		t.Fatal(r)
	}
}

func TestPendingAndRefreshRace(t *testing.T) {
	for range 32 {
		e, _ := start(t, fixture())
		var wg sync.WaitGroup
		replies := make(chan Reply, 2)
		for _, id := range []string{"ui", "refresh"} {
			wg.Go(func() {
				c := fixture()
				c.Base, c.Revision = "a", id
				if id == "ui" {
					c.Listen = "127.0.0.1:19083"
				} else {
					c.Nodes[0].Password = "changed"
				}
				replies <- e.Change("apply", wire(c), "", "")
			})
		}
		wg.Wait()
		a, b := <-replies, <-replies
		if a.Error != nil {
			a, b = b, a
		}
		if a.Error != nil || b.Error == nil || b.Error.Code != "conflict" || a.Saved != b.Saved {
			t.Fatal(a, b)
		}
		e.Close()
	}
}
