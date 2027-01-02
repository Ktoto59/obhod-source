// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
	"github.com/sagernet/sing/common/domain"
	M "github.com/sagernet/sing/common/metadata"
)

func benchmarkList(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("x%06d.bench.test", i)
	}
	return names
}

func BenchmarkList(b *testing.B) {
	names := benchmarkList(100000)
	path := filepath.Join(b.TempDir(), "sites.json")
	data, _ := json.Marshal(map[string]any{"version": 3, "rules": []any{map[string]any{"domain_suffix": names}}})
	if err := os.WriteFile(path, data, 0600); err != nil {
		b.Fatal(err)
	}
	cfg := fixture()
	cfg.Limits.MemoryMiB = 256
	cfg.Lists = []config.List{{ID: "sites", Path: path}}
	raw := wire(cfg)
	b.Run("read", func(b *testing.B) {
		b.SetBytes(int64(len(data)))
		for b.Loop() {
			got, err := config.ReadFile(path, len(data))
			if err != nil || len(got) != len(data) {
				b.Fatalf("read %d bytes: %v", len(got), err)
			}
		}
	})
	b.Run("strictJSON", func(b *testing.B) {
		b.SetBytes(int64(len(data)))
		for b.Loop() {
			if _, err := candidate(raw); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("prepare", func(b *testing.B) {
		b.SetBytes(int64(len(data)))
		for b.Loop() {
			c, err := candidate(raw)
			if err != nil {
				b.Fatal(err)
			}
			s, _, err := prepare(c, nil, transport.Plain)
			if err != nil {
				b.Fatal(err)
			}
			if _, err = body(c); err != nil {
				b.Fatal(err)
			}
			s.release()
		}
	})
	// Run both implementations through the same destination and matcher
	// wrapper, using the same sorted names and the same process.
	for _, implementation := range []struct {
		prefix string
		build  func(config.List) *matcher
	}{
		{"sing/", func(l config.List) *matcher {
			return &matcher{names: domain.NewMatcher(l.Exact, l.Domains, false)}
		}},
		{"native/", buildMatcher},
	} {
		l := config.List{Domains: names}
		b.Run(implementation.prefix+"build", func(b *testing.B) {
			for b.Loop() {
				implementation.build(l)
			}
		})
		m := implementation.build(l)
		for _, name := range []string{"sub.x058897.bench.test", "x050000.bench.test", "missing.other.example"} {
			dst := M.Socksaddr{Fqdn: name, Port: 443}
			b.Run(implementation.prefix+name, func(b *testing.B) {
				for b.Loop() {
					if m.match("tcp", dst) != (name[0] != 'm') {
						b.Fatal("mismatch")
					}
				}
			})
		}
	}
}
