// SPDX-License-Identifier: GPL-3.0-or-later
package vision

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// Cross the real padding boundary in both directions. The receiver may see
// an already unframed reply even before local padding ends.
func TestVisionEstablishedTransition(t *testing.T) {
	for _, early := range []bool{false, true} {
		first, second := net.Pipe()
		t.Cleanup(func() { first.Close(); second.Close() })
		for _, c := range []net.Conn{first, second} {
			if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		out := stream(t, first)
		in := stream(t, second)
		if !out.isPadding.Load() || !in.isPadding.Load() {
			t.Fatal("inactive at start")
		}
		transfer := func(w net.Conn, r net.Conn, p []byte) {
			t.Helper()
			ready := make(chan error, 1)
			go func() {
				n, err := w.Write(p)
				if err == nil && n != len(p) {
					err = io.ErrShortWrite
				}
				ready <- err
			}()
			b := make([]byte, len(p))
			_, err := io.ReadFull(r, b)
			if err != nil || !bytes.Equal(b, p) {
				t.Fatalf("read %d: %v", len(p), err)
			}
			if err := <-ready; err != nil {
				t.Fatal(err)
			}
		}
		if early {
			transfer(second, out, bytes.Repeat([]byte("ordinary reply"), 5))
		}
		for i := 0; i < 10; i++ {
			transfer(out, in, bytes.Repeat([]byte{byte('a' + i)}, 128+i))
		}
		if out.isPadding.Load() {
			t.Fatal("padding did not finish")
		}
		transfer(out, in, bytes.Repeat([]byte("data"), 2500))
		if early {
			transfer(second, out, bytes.Repeat([]byte("reply"), 2333))
		} else {
			for i := 0; i < 10; i++ {
				transfer(in, out, bytes.Repeat([]byte{byte('k' + i)}, 256+i))
			}
			if in.isPadding.Load() {
				t.Fatal("return padding did not finish")
			}
		}
		if out.isPadding.Load() {
			t.Fatal("padding restarted")
		}
		out.Close()
		in.Close()
	}
}
