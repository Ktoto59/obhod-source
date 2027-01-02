// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
)

func TestMaterializedLists(t *testing.T) {
	c := fixture()
	c.Nodes[0].Password = "lab-<> & \"lists\": [ ]"
	c.Lists = []config.List{
		{ID: "many", Domains: benchmarkList(2100)},
		{ID: "other", Exact: []string{"second.test"}},
	}
	e, db := start(t, c)
	check := func(doc []byte) {
		t.Helper()
		actual, err := config.Parse(doc)
		if err != nil {
			t.Fatal(err)
		}
		canonical, err := body(e.Config())
		if err != nil {
			t.Fatal(err)
		}
		expected, err := config.Parse(canonical)
		if err != nil || !reflect.DeepEqual(actual, expected) || len(doc) != len(canonical) {
			t.Fatal("materialized config mismatch", err)
		}
	}
	check(db.j.Active)
	initial := bytes.Clone(db.j.Active)
	origin := e.current.Load()
	if len(origin.listJSON) == 0 || !bytes.Contains(initial, origin.listJSON) {
		t.Fatal("expected encoded list array")
	}
	change := func(op, want string) {
		t.Helper()
		if r := e.Change(op, wire(c), "", ""); r.Result != want {
			t.Fatalf("%s: %+v", op, r)
		}
		check(db.j.Active)
	}
	c.Revision, c.Base, c.Groups[0].Selected = "b", "a", "B"
	change("plan", "planned")
	db.failed = true
	change("apply", "error")
	db.failed = false
	if db.count != 1 || !bytes.Equal(initial, db.j.Active) || origin != e.current.Load() {
		t.Fatal("dry run or failed write changed live data")
	}
	change("apply", "applied")
	if !bytes.Equal(initial, db.j.Previous) || !bytes.Equal(origin.listJSON, e.current.Load().listJSON) ||
		&origin.listJSON[0] == &e.current.Load().listJSON[0] {
		t.Fatal("mutable list alias or wrong previous revision")
	}
	c.Revision, c.Base = "new-list", "b"
	c.Lists[0].Domains[15] = "changed.test"
	change("apply", "applied")
	c.Revision, c.Base = "reordered", "new-list"
	c.Lists[0], c.Lists[1] = c.Lists[1], c.Lists[0]
	change("apply", "applied")
	c.Revision, c.Base, c.Listen = "pending", "reordered", "127.0.0.1:32122"
	change("apply", "restart_required")
	e.Close()
	recovered, err := New(nil, db, false)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	if recovered.Status(false).Pending != "pending" || recovered.Config().Listen == c.Listen || len(recovered.current.Load().listJSON) != 0 {
		t.Fatal("unexpected pending activation or reuse of unverified bytes")
	}
	if r := recovered.Change("rollback", nil, "pending", "back"); r.Result != "applied" || recovered.Config().Lists[0].ID != "many" {
		t.Fatal("rollback lost list order", r)
	}
}

func TestMaterializedBudget(t *testing.T) {
	c := fixture()
	c.Lists = []config.List{{ID: "large", Domains: benchmarkList(2050)}}
	c.Lists[0].IndexDigest = fingerprint(c.Lists[0])
	prev := &snapshot{cfg: &c}
	old, err := prev.document(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for extra := 0; extra <= 1; extra++ {
		v := c
		// Size checks should be independent of node validation, also on plan.
		v.Nodes = append([]config.Node(nil), c.Nodes...)
		v.Nodes[0].Password += strings.Repeat("a", config.MaxDocument-len(old)+extra)
		for _, dry := range []bool{true, false} {
			next := &snapshot{cfg: &v}
			doc, err := next.document(prev, dry)
			if extra == 0 && (err != nil || !dry && len(doc) != config.MaxDocument) {
				t.Fatalf("cap rejected: bytes=%d err=%v", len(doc), err)
			}
			if extra > 0 && (err == nil || config.Public(err).Code != "resource_limit") {
				t.Fatal("accepted document over the limit")
			}
		}
	}
	if !json.Valid(prev.listJSON) {
		t.Fatal("previous list encoding damaged by preview")
	}
}
