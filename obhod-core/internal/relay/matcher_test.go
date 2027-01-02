// SPDX-License-Identifier: GPL-3.0-or-later
package relay

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing/common/domain"
)

func BenchmarkMatcher(b *testing.B) {
	for _, n := range []int{100, 100000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			names := make([]string, n)
			for i := range names {
				names[i] = fmt.Sprintf("site%d.test", i)
			}
			raw := strings.Join(names, "\n")
			b.Run("parse", func(b *testing.B) {
				for b.Loop() {
					strings.Split(raw, "\n")
				}
			})
			b.Run("build", func(b *testing.B) {
				for b.Loop() {
					domain.NewMatcher(nil, names, false)
				}
			})
			a := domain.NewMatcher(nil, names, false)
			b.Run("match", func(b *testing.B) {
				for b.Loop() {
					if !a.Match("a.site95.test") {
						b.Fatal("miss")
					}
				}
			})
			var active atomic.Pointer[domain.Matcher]
			other := domain.NewMatcher(nil, names, false)
			active.Store(a)
			b.Run("publish", func(b *testing.B) {
				for b.Loop() {
					other = active.Swap(other)
				}
			})
		})
	}
}
