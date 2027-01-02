// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	M "github.com/sagernet/sing/common/metadata"
)

// BenchmarkHousehold isolates configuration work from the relay. Hold the
// resources for 64 TCP flows over four generations without opening sockets.
// Use actual persistent storage, including the active and previous profiles.
func BenchmarkHousehold(b *testing.B) {
	dir := b.TempDir()
	c := fixture()
	c.Limits.MemoryMiB = 256
	for i := 2; i < 21; i++ {
		n := c.Nodes[1]
		n.ID, n.Port = fmt.Sprintf("n%d", i), 11000+uint16(i)
		c.Nodes = append(c.Nodes, n)
		c.Groups[0].Members = append(c.Groups[0].Members, n.ID)
	}
	r := config.Rule{ID: "external", Target: "main"}
	total := int64(0)
	for i := 0; i < 9; i++ {
		names := make([]string, 0, 11112)
		for j := i; j < 100000; j += 9 {
			names = append(names, fmt.Sprintf("site%06d.lab.test", j))
		}
		id := fmt.Sprintf("list%d", i)
		path := filepath.Join(dir, id+".json")
		data, err := json.Marshal(map[string]any{"version": 3, "rules": []any{map[string]any{"domain_suffix": names}}})
		if err != nil {
			b.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			b.Fatal(err)
		}
		b.Logf("%s %d %x", id, len(data), sha256.Sum256(data))
		total += int64(len(data))
		c.Lists = append(c.Lists, config.List{ID: id, Path: path, Format: "source", SHA256: fmt.Sprintf("%x", sha256.Sum256(data))})
		r.Lists = append(r.Lists, id)
	}
	c.Rules[0] = r
	for _, action := range []string{"plan", "apply", "noop"} {
		b.Run(action, func(b *testing.B) {
			cfg := c
			cfg.Groups = append([]config.Group(nil), c.Groups...)
			file := persist.File{Path: filepath.Join(dir, action)}
			e, err := New(wire(cfg), file, false)
			if err != nil {
				b.Fatal(err)
			}
			defer e.Close()
			if err = e.CommitStart(); err != nil {
				b.Fatal(err)
			}
			seq := 0
			change := func(op string, check bool) {
				seq++
				cfg.Base, cfg.Revision = cfg.Revision, fmt.Sprintf("r%d", seq)
				before := cfg.Groups[0].Selected
				if op != "noop" {
					cfg.Groups[0].Selected = "AB"[seq%2 : seq%2+1]
				}
				expected := "applied"
				switch op {
				case "noop":
					op, expected = "apply", "noop"
				case "plan":
					expected = "planned"
				}
				got := e.Change(op, wire(cfg), "", "")
				if got.Result != expected {
					b.Fatalf("want %s: %+v", expected, got)
				}
				if expected != "applied" {
					cfg.Revision, cfg.Groups[0].Selected = cfg.Base, before
					seq--
				}
				if check && got.Active != cfg.Revision {
					b.Fatalf("wrong active: %+v", got)
				}
			}
			for i, count := range []int{6, 7, 8, 43} {
				if i > 0 {
					change("apply", true)
				}
				for j := 0; j < count; j++ {
					f, err := e.Acquire(b.Context(), "tcp", M.ParseSocksaddr("site000052.lab.test:443"))
					if err != nil {
						b.Fatal(err)
					}
					defer f.Release()
					if f.node.Spec.ID != cfg.Groups[0].Selected {
						b.Fatal("unexpected selection")
					}
				}
			}
			b.SetBytes(total)
			b.ReportAllocs()
			for b.Loop() {
				change(action, true)
			}
			info, err := os.Stat(file.Path)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportMetric(float64(info.Size()), "journal-bytes")
		})
	}
}
