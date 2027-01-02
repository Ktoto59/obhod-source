// SPDX-License-Identifier: GPL-3.0-or-later
package control

import (
	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	"testing"
)

func TestCoordinatedProfileWrite(t *testing.T) {
	e, err := core.New([]byte(`{"schema":1,"revision":"a","listen":"127.0.0.1:18100","final":"block"}`), persist.File{}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err = e.CommitStart(); err != nil {
		t.Fatal(err)
	}
	s := &Server{Engine: e, Managed: true}
	r := Request{IPC: core.IPC, Config: []byte(`{"schema":1,"revision":"b","base":"a","listen":"127.0.0.1:18100","final":"direct"}`)}
	for _, cmd := range []string{"apply", "rollback", "discard", "reload"} {
		r.Command = cmd
		if result := s.dispatch(r); result.Error == nil || result.Error.Code != "conflict" {
			t.Fatal(result)
		}
	}
	r.Command = "plan"
	if result := s.dispatch(r); result.Active != "a" || result.Result != "planned" {
		t.Fatal(result)
	}
	r.Command = "apply"
	r.Managed = true
	if result := s.dispatch(r); result.Active != "b" || result.Result != "applied" {
		t.Fatal(result)
	}
	if result := s.dispatch(Request{IPC: core.IPC, Command: "status", Settled: true}); !result.Managed || result.Active != "b" || result.Operation != 1 {
		t.Fatal(result)
	}
}
