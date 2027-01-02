// SPDX-License-Identifier: GPL-3.0-or-later
package anysession

import (
	"github.com/anytls/sing-anytls/padding"
	"testing"
)

func TestBoundedPadding(t *testing.T) {
	if !validPadding(padding.DefaultPaddingScheme) {
		t.Fatal("upstream defaults rejected")
	}
	for _, v := range []string{"", "stop=8\n0=1-999999999", "stop=2147483648", "stop=8\n1=5-99999999", "stop=8\n0=2048-2048"} {
		if validPadding([]byte(v)) {
			t.Fatal("unbounded padding")
		}
	}
}
