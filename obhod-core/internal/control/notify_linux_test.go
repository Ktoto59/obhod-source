// SPDX-License-Identifier: GPL-3.0-or-later
package control

import (
	"encoding/binary"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/fileevent"
)

func TestUnalignedInotify(t *testing.T) {
	for alignment := 0; alignment < 4; alignment++ {
		raw := make([]byte, 64+alignment)[alignment:]
		for _, off := range []int{0, 32} {
			binary.NativeEndian.PutUint32(raw[off+12:], 16)
		}
		copy(raw[16:], "draft")
		copy(raw[48:], "committed.json")
		if fileevent.Changed(raw[:32], "committed.json") || !fileevent.Changed(raw, "committed.json") {
			t.Fatal(alignment)
		}
		for _, size := range []int{1, 11, 15, 17, 31, 33, 63} {
			if !fileevent.Changed(raw[:size], "other") {
				t.Fatalf("ignored short record at %d", size)
			}
		}
		for _, length := range []uint32{0, 0x80000000, 0xffffffff} {
			binary.NativeEndian.PutUint32(raw[12:], length)
			if !fileevent.Changed(raw, "other") {
				t.Fatalf("ignored overflow %d", length)
			}
		}
	}
}

func FuzzInotify(f *testing.F) {
	f.Add(make([]byte, 16))
	f.Add([]byte{1, 2, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		fileevent.Changed(data, "committed.json")
	})
}
