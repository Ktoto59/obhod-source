// SPDX-License-Identifier: GPL-3.0-or-later
package control

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	M "github.com/sagernet/sing/common/metadata"
)

func TestCommittedManifest(t *testing.T) {
	for _, events := range []bool{false, true} {
		t.Run(fmt.Sprint(events), func(t *testing.T) {
			dir := t.TempDir()
			file, list := filepath.Join(dir, "committed.json"), filepath.Join(dir, "sites.json")
			db := persist.File{Path: filepath.Join(dir, "journal")}
			put := func(path string, b []byte) {
				t.Helper()
				if err := persist.Atomic(path, b); err != nil {
					t.Fatal(err)
				}
			}
			one, two := []byte(`{"version":3,"rules":[{"domain":["one.test"]}]}`), []byte(`{"version":3,"rules":[{"domain":["two.test"]}]}`)
			manifest := func(base, rev string, raw []byte) []byte {
				c := config.Config{Schema: 1, Revision: rev, Base: base, Listen: "127.0.0.1:18100",
					Lists: []config.List{{ID: "domains", Path: list, SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}},
					Rules: []config.Rule{{ID: "use", Lists: []string{"domains"}, Target: "direct"}}, Final: "block"}
				b, err := json.Marshal(c)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			initial := manifest("", "one", one)
			put(list, one)
			put(file, initial)
			engine, err := core.New(initial, db, false)
			if err != nil {
				t.Fatal(err)
			}
			defer engine.Close()
			if err := engine.CommitStart(); err != nil {
				t.Fatal(err)
			}
			s := &Server{Engine: engine, Source: file}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				if events {
					s.Watch(ctx, initial)
				} else {
					s.observe(ctx, sha256.Sum256(initial), nil, 70*time.Millisecond, 18*time.Millisecond)
				}
			}()
			defer func() { cancel(); <-done }()
			wait := func(rev string, gen uint64, errCode string) {
				t.Helper()
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					status := engine.Status(false)
					if status.Active == rev && status.Generation == gen && (status.Error == nil && errCode == "" || status.Error != nil && status.Error.Code == errCode) {
						return
					}
					time.Sleep(12 * time.Millisecond)
				}
				t.Fatal(engine.Status(false))
			}
			put(filepath.Join(dir, "draft"), manifest("one", "draft", two))
			put(list, two)
			time.Sleep(210 * time.Millisecond)
			wait("one", 1, "")
			put(file, manifest("one", "wrong", one))
			wait("one", 1, "invalid_config")
			put(file, []byte(`{"schema":`))
			put(file, manifest("one", "two", two))
			wait("two", 2, "")
			if _, err := engine.Acquire(ctx, "tcp", M.ParseSocksaddr("one.test:80")); err == nil {
				t.Fatal("stale list")
			}
			f, err := engine.Acquire(ctx, "tcp", M.ParseSocksaddr("two.test:80"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Release()
			// Same ID and material via IPC, reload and three atomic renames.
			for range 3 {
				put(file, manifest("one", "two", two))
				r := s.dispatch(Request{IPC: core.IPC, Command: "reload"})
				if r.Result != "noop" || r.Generation != 2 {
					t.Fatal(r)
				}
			}
			put(list, one)
			raw := manifest("two", "three", one)
			put(file, raw)
			res := s.dispatch(Request{IPC: core.IPC, Command: "apply", Config: raw})
			if res.Error != nil || res.Generation != 3 {
				t.Fatal(res)
			}
			time.Sleep(550 * time.Millisecond)
			wait("three", 3, "")
			if f.Context.Err() != nil {
				t.Fatal("existing connection interrupted")
			}
			if _, err := os.Stat(db.Path); err != nil {
				t.Fatal(err)
			}
		})
	}
}
