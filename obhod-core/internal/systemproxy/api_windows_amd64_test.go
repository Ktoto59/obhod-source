// SPDX-License-Identifier: GPL-3.0-or-later
package systemproxy

import (
	"testing"
	"unsafe"
)

func TestWininetLayout(t *testing.T) {
	r := records{}
	if unsafe.Sizeof(list{}) != 32 || unsafe.Sizeof(r) != 48 || unsafe.Offsetof(r.Flags) != 8 || unsafe.Offsetof(r.Server) != 24 || unsafe.Offsetof(r.Bypass) != 40 {
		t.Fatal("ABI mismatch")
	}
	if query.Find() != nil || set.Find() != nil || free.Find() != nil {
		t.Fatal("wininet entry points missing")
	}
}
