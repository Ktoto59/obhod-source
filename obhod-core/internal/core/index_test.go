// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/sagernet/sing/common/domain"
	M "github.com/sagernet/sing/common/metadata"
)

func TestIndexedMatchesSing(t *testing.T) {
	l := config.List{Domains: append(benchmarkList(4096), ".only.test", "both.test", "dual.test", ".child.test"), Exact: []string{"exact.test", "both.test", "child.test", "notchild.test"}}
	if err := normalizeList(&l, "test"); err != nil {
		t.Fatal(err)
	}
	m := buildMatcher(l)
	if m.large == nil || m.names != nil {
		t.Fatal("not using large list index")
	}
	ref := domain.NewMatcher(l.Exact, l.Domains, false)
	for i := 0; i < 5400; i++ {
		names := []string{fmt.Sprintf("x%06d.bench.test", i)}
		if i == 0 {
			names = append(names, "only.test", "both.test", "dual.test", "exact.test", "child.test", "notchild.test", "test", "invalid", "aboth.test", "elsewhere.example")
		}
		for _, name := range names {
			for _, s := range []string{name, "sub." + name, "foo.bar." + name, "0" + name} {
				if m.match("tcp", M.Socksaddr{Fqdn: s, Port: 1}) != ref.Match(s) {
					t.Errorf("inconsistent lookup for %q", s)
				}
			}
		}
	}
}
func FuzzIndex(f *testing.F) {
	f.Add("example.org", "child.example.org", "exact.example.org", "sub.child.example.org")
	f.Add("t", "t", "t", "x.t")
	f.Fuzz(func(t *testing.T, sub, dot, exact, name string) {
		for _, s := range []string{sub, dot, exact, name} {
			if !config.ValidDomain(s) {
				return
			}
		}
		l := config.List{Domains: []string{sub, "." + dot}, Exact: []string{exact}}
		ref := domain.NewMatcher(l.Exact, l.Domains, false)
		if indexNames(l).match(name) != ref.Match(name) {
			t.Fatal("mismatch")
		}
	})
}

func TestIndexSelectionBoundaries(t *testing.T) {
	for _, tc := range []struct {
		count, bytes int
		large        bool
	}{
		{2047, 0, false}, {2048, 0, true}, {2049, 0, true},
		{1024, 32767, false}, {1024, 32768, true}, {1024, 32769, true},
		{100000, 0, true},
	} {
		t.Run(fmt.Sprintf("n%d_size%d", tc.count, tc.bytes), func(t *testing.T) {
			l := config.List{}
			for i := range tc.count {
				s := fmt.Sprintf("d%05d.test", i)
				if i%3 == 2 {
					s = "." + s
				}
				if tc.bytes != 0 {
					size := 32
					if i == 0 {
						size += tc.bytes - 32*tc.count
					}
					s += strings.Repeat("z", size-len(s))
				}
				if i%3 == 0 {
					l.Exact = append(l.Exact, s)
				} else {
					l.Domains = append(l.Domains, s)
				}
			}
			if err := normalizeList(&l, "test"); err != nil {
				t.Fatal(err)
			}
			m := buildMatcher(l)
			if (m.large != nil) != tc.large || (m.names != nil) == tc.large {
				t.Fatal("incorrect index at boundary")
			}
			ref := domain.NewMatcher(l.Exact, l.Domains, false)
			idx := indexNames(l)
			check := func(name string, want bool) {
				tcp := M.Socksaddr{Fqdn: name, Port: 443}
				if ref.Match(name) != want || idx.match(name) != want || m.match("tcp", tcp) != want {
					t.Fatalf("match(%s) must be %v", name, want)
				}
			}
			for _, exact := range l.Exact {
				check(exact, true)
				check("sub."+exact, false)
				check("a"+exact, false)
			}
			for _, suffix := range l.Domains {
				name := strings.TrimPrefix(suffix, ".")
				check(name, suffix == name)
				check("x.y."+name, true)
				check("a"+name, false)
			}
		})
	}
}
