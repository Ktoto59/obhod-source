// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
	M "github.com/sagernet/sing/common/metadata"
)

// Use the fixture, in-memory journal and lease helpers from engine_test.go.
// No dial, listener, live DNS, external lists or scheduled probe is needed.
func TestExistingFlowsOnApply(t *testing.T) {
	const dst = "www.lab.test:443"
	for _, tc := range []struct {
		name                 string
		cancelTCP, cancelUDP bool
		nextTCP, nextUDP     string
	}{
		{"selection", false, false, "B", "B"},
		{"removed-without-revoke", false, false, "B", "B"},
		{"block-new-only", false, false, "block", "A"},
		{"immediate", true, false, "block", "A"},
		{"earlier-direct", false, false, "direct", "A"},
		{"revoke", true, true, "B", "B"},
		{"disabled", true, true, "B", "B"},
		{"failed-commit-retry", true, false, "block", "A"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fixture()
			e, db := start(t, c)
			tcp := flow(t, e, dst, "tcp", "A")
			udp := flow(t, e, dst, "udp", "A")
			other := flow(t, e, "[2001:db8::5]:443", "tcp", "B")
			before := bytes.Clone(db.j.Active)
			c.Base, c.Revision = c.Revision, "b"
			switch tc.name {
			case "selection":
				c.Groups[0].Selected = "B"
			case "removed-without-revoke", "revoke", "disabled":
				c.Groups[0].Members, c.Groups[0].Selected = []string{"B"}, "B"
				if tc.name == "disabled" {
					c.Nodes[0].Disabled = true
				} else {
					c.Nodes = c.Nodes[1:]
					if tc.name == "revoke" {
						c.Revoke = []string{"A"}
					}
				}
			default:
				block := config.Rule{ID: "web-block", Network: "tcp", Ports: []uint16{443}, Domains: []string{"lab.test"}, Target: "block", Immediate: tc.name != "block-new-only"}
				c.Rules = append([]config.Rule{block}, c.Rules...)
				if tc.name == "earlier-direct" {
					allow := config.Rule{ID: "allow", Network: "tcp", Exact: []string{"www.lab.test"}, Target: "direct"}
					c.Rules = append([]config.Rule{allow}, c.Rules...)
				}
			}
			raw := wire(c)
			unchanged := func(r Reply) {
				t.Helper()
				if r.Active != "a" || r.Generation != 1 || r.Old != 0 || db.count != 1 || !bytes.Equal(db.j.Active, before) ||
					tcp.Context.Err() != nil || udp.Context.Err() != nil || other.Context.Err() != nil {
					t.Fatalf("premature cutover: %+v, writes=%d", r, db.count)
				}
				flow(t, e, dst, "tcp", "A").Release()
			}
			plan := e.Change("plan", raw, "", "")
			if plan.Result != "planned" {
				t.Fatal(plan)
			}
			unchanged(plan)
			if tc.name == "failed-commit-retry" {
				db.failed = true
				failed := e.Change("apply", raw, "", "")
				db.failed = false
				if failed.Error == nil || failed.Error.Code != "commit_failed" {
					t.Fatal(failed)
				}
				unchanged(failed)
			}
			r := e.Change("apply", raw, "", "")
			if r.Result != "applied" || r.Active != "b" || r.Generation != 2 || r.Old != 3 || r.TCP != 2 || r.UDP != 1 ||
				db.count != 2 || !bytes.Equal(db.j.Previous, before) {
				t.Fatalf("bad cutover: %+v, writes=%d", r, db.count)
			}
			if (tcp.Context.Err() != nil) != tc.cancelTCP || (udp.Context.Err() != nil) != tc.cancelUDP || other.Context.Err() != nil ||
				tcp.node.Spec.ID != "A" || udp.node.Spec.ID != "A" || other.node.Spec.ID != "B" {
				t.Fatalf("old leases: tcp=%v udp=%v other=%v", tcp.Context.Err(), udp.Context.Err(), other.Context.Err())
			}
			if tc.nextTCP == "block" {
				got, err := e.Acquire(t.Context(), "tcp", M.ParseSocksaddr(dst))
				if got != nil {
					got.Release()
					t.Fatal("blocked TCP lease admitted")
				}
				if !errors.Is(err, transport.ErrDenied) {
					t.Fatalf("unexpected block error: %v", err)
				}
			} else {
				flow(t, e, dst, "tcp", tc.nextTCP).Release()
			}
			fresh := flow(t, e, dst, "udp", tc.nextUDP)
			if r := e.Status(false); r.Old != 3 || r.UDP != 2 {
				t.Fatal(r)
			}
			tcp.Release()
			udp.Release()
			other.Release()
			if r := e.Status(false); r.Old != 0 || r.TCP != 0 || r.UDP != 1 || fresh.Context.Err() != nil {
				t.Fatal(r)
			}
		})
	}
}
