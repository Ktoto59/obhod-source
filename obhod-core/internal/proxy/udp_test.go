// SPDX-License-Identifier: GPL-3.0-or-later
package proxy

import (
	"context"
	"errors"
	"testing"
)

func TestRevokedSessionCannotSendBeforeClose(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	c := timed{ctx: ctx}
	cancel()
	if n, err := c.Write([]byte("must not be sent")); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal(n, err)
	}
}

func FuzzSocksDatagram(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 1})
	f.Add([]byte{0, 1, 2})
	f.Fuzz(func(t *testing.T, b []byte) {
		a, p, ok := parsePacket(b)
		if ok && (!a.IsValid() || len(p) > len(b)) {
			t.Fatal("invalid packet")
		}
	})
}
