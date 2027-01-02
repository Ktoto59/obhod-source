// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"errors"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"testing"
	"time"
)

type stagedNetwork struct {
	stage, publish, restore, fix error
	entered, release             chan struct{}
	restores, publishes          int
	current                      string
}

func (n *stagedNetwork) Stage(_, next *config.Config) (func() error, func() error, error) {
	if n.stage != nil {
		return nil, nil, n.stage
	}
	if n.entered != nil {
		close(n.entered)
		<-n.release
	}
	return func() error {
			n.publishes++
			if n.publish == nil {
				n.current = next.Revision
			}
			return n.publish
		}, func() error {
			n.restores++
			return n.restore
		}, nil
}
func (n *stagedNetwork) Reconcile(cfg *config.Config) error {
	if n.fix == nil {
		n.current = cfg.Revision
	}
	return n.fix
}
func TestNetworkCommitBoundaries(t *testing.T) {
	bad := errors.New("synthetic network failure")
	for _, step := range []string{"stage", "write", "restore", "publish", "success"} {
		t.Run(step, func(t *testing.T) {
			c := fixture()
			e, db := start(t, c)
			net := &stagedNetwork{current: "a"}
			e.SetNetwork(net)
			old := flow(t, e, "lab.test:80", "tcp", "A")
			c.Base, c.Revision, c.Groups[0].Selected = "a", "b", "B"
			switch step {
			case "stage":
				net.stage = bad
			case "write":
				db.failed = true
			case "restore":
				db.failed = true
				net.restore = bad
			case "publish":
				net.publish = bad
			}
			if dry := e.Change("plan", wire(c), "", ""); dry.Error != nil || net.restores+net.publishes != 0 {
				t.Fatal(dry)
			}
			result := e.Change("apply", wire(c), "", "")
			if (result.Error == nil) != (step == "success") || old.Context.Err() != nil {
				t.Fatal(result)
			}
			committed := step == "success" || step == "publish"
			target, rev := "A", "a"
			if committed {
				target, rev = "B", "b"
			}
			if result.Active != rev || (net.publishes > 0) != committed || (net.restores > 0) != db.failed {
				t.Fatal(result, net)
			}
			flow(t, e, "lab.test:80", "tcp", target)
			recovered, err := New(nil, db, false)
			if err != nil {
				t.Fatal(err)
			}
			defer recovered.Close()
			if recovered.Config().Revision != rev {
				t.Fatal("unexpected recovery marker")
			}
			held := step == "publish" || step == "restore"
			if held != result.NetworkPending {
				t.Fatal(result)
			}
			if held {
				retry := e.Change("apply", wire(c), "", "")
				if retry.Error == nil || retry.Error.Code != "network_pending" {
					t.Fatal("false success", retry)
				}
				net.fix = bad
				if r := e.Reconcile(); r.Error == nil || !r.NetworkPending {
					t.Fatal(r)
				}
				net.fix = nil
				if r := e.Reconcile(); r.Error != nil || r.NetworkPending || net.current != rev {
					t.Fatal(r)
				}
				if r := e.Status(false); r.Error != nil || r.Result != "reconciled" {
					t.Fatal(r)
				}
			}
		})
	}
}
func TestLostReceiptWaitsForCommitWithoutBlockingTraffic(t *testing.T) {
	c := fixture()
	e, _ := start(t, c)
	n := &stagedNetwork{entered: make(chan struct{}), release: make(chan struct{})}
	e.SetNetwork(n)
	c.Base, c.Revision, c.Groups[0].Selected = "a", "b", "B"
	go e.Change("apply", wire(c), "", "")
	<-n.entered
	released := false
	defer func() {
		if !released {
			close(n.release)
		}
	}()
	settled := make(chan Reply, 1)
	go func() { settled <- e.SettledStatus(false) }()
	if r := e.Status(false); r.Active != "a" {
		t.Fatal(r)
	}
	flow(t, e, "lab.test:80", "tcp", "A")
	select {
	case r := <-settled:
		t.Fatal("sampled before write completed", r)
	case <-time.After(20 * time.Millisecond):
	}
	close(n.release)
	released = true
	select {
	case r := <-settled:
		if r.Active != "b" || r.Operation != 1 || r.NetworkPending {
			t.Fatal(r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("writer did not finish")
	}
	flow(t, e, "lab.test:80", "tcp", "B")
}
