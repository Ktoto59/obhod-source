// SPDX-License-Identifier: GPL-3.0-or-later
package vision

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
)

var fixtureID = [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

type testStream struct {
	net.Conn
	io.Reader
}

func (f *testStream) Read(p []byte) (int, error) { return f.Reader.Read(p) }
func (f *testStream) Close() error               { return nil }

func stream(t *testing.T, raw net.Conn) *VisionConn {
	t.Helper()
	c, err := NewVisionConn(raw, tls.Client(raw, &tls.Config{ServerName: "local.test"}), fixtureID, logger.NOP())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func sampleFrame() []byte {
	p := append([]byte{}, fixtureID[:]...)
	return append(p, commandPaddingContinue, 0, 3, 0, 1, 'a', 'b', 'c', 0, commandPaddingEnd, 0, 1, 0, 2, 'd', 0, 0, 'e', 'f')
}

func TestVisionSplits(t *testing.T) {
	payload := sampleFrame()
	for _, size := range []int{1, 2, 5, 16384} {
		for cut := 0; cut < len(payload); cut++ {
			var pieces []io.Reader
			if cut == 0 {
				for _, v := range payload {
					pieces = append(pieces, bytes.NewReader([]byte{v}))
				}
			} else {
				pieces = []io.Reader{bytes.NewReader(payload[:cut]), bytes.NewReader(payload[cut:])}
			}
			c := stream(t, &testStream{Reader: io.MultiReader(pieces...)})
			chunk := make([]byte, size)
			var result []byte
			for {
				n, err := c.Read(chunk)
				result = append(result, chunk[:n]...)
				if err == io.EOF {
					break
				}
				if err != nil || n == 0 {
					t.Fatalf("size %d split %d read %d error %v", size, cut, n, err)
				}
			}
			if !bytes.Equal(result, []byte("abcdef")) {
				t.Fatalf("size %d split %d got %d payload bytes", size, cut, len(result))
			}
		}
	}
}

func TestVisionRaw(t *testing.T) {
	// A legacy peer may reply without a padded stream.
	p := append(append([]byte{}, fixtureID[:5]...), 9, 8, 7)
	c := stream(t, &testStream{Reader: io.MultiReader(bytes.NewReader(p[:3]), bytes.NewReader(p[3:]))})
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, p) {
		t.Fatalf("unframed read length %d, %v", len(got), err)
	}
}

func TestVisionTruncated(t *testing.T) {
	p := sampleFrame()
	for _, cut := range []int{1, 12, 17, 20, 22, 24, 27, 31, 32} {
		c := stream(t, &testStream{Reader: bytes.NewReader(p[:cut])})
		b, err := io.ReadAll(c)
		if !errors.Is(err, io.ErrUnexpectedEOF) || len(b) > 4 {
			t.Fatalf("split %d got %d bytes, %v", cut, len(b), err)
		}
	}
	bad := append(append([]byte{}, fixtureID[:]...), 14, 0, 1, 0, 0, 42)
	if got, err := io.ReadAll(stream(t, &testStream{Reader: bytes.NewReader(bad)})); err == nil || len(got) != 0 {
		t.Fatal("unexpected frame accepted")
	}
}

func TestVisionConcurrent(t *testing.T) {
	// A write stalled in the socket must not prevent incoming traffic.
	a, b := net.Pipe()
	defer b.Close()
	c := stream(t, a)
	c.SetDeadline(time.Now().Add(3 * time.Second))
	b.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan error, 2)
	go func() { _, err := c.Write([]byte("hello")); done <- err }()
	go func() { _, err := b.Write(sampleFrame()); done <- err }()
	got := make([]byte, 6)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "abcdef" {
		t.Fatalf("duplex read %v", err)
	}
	if n, err := b.Read(make([]byte, 8192)); err != nil || n < 26 {
		t.Fatalf("duplex write %v", err)
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestVisionDirect(t *testing.T) {
	// Buffered plaintext from both TLS readers precedes further direct input.
	body := append(append([]byte{}, fixtureID[:]...), commandPaddingDirect, 0, 1, 0, 0, 'a')
	c := stream(t, &testStream{Reader: io.MultiReader(bytes.NewReader(body), bytes.NewReader([]byte("d")))})
	c.input.Reset([]byte("b"))
	c.rawInput.Write([]byte("c"))
	data, err := io.ReadAll(c)
	if err != nil || string(data) != "abcd" {
		t.Fatalf("direct read length %d, %v", len(data), err)
	}
}

func FuzzVisionFrames(f *testing.F) {
	f.Add([]byte("abc"), byte(1), byte(1))
	f.Add([]byte{}, byte(12), byte(20))
	f.Fuzz(func(t *testing.T, body []byte, pad, span byte) {
		if len(body) > 32768 {
			return
		}
		frame := append([]byte{}, fixtureID[:]...)
		for _, cmd := range []byte{commandPaddingContinue, commandPaddingEnd} {
			frame = append(frame, cmd, byte(len(body)>>8), byte(len(body)), 0, pad)
			frame = append(frame, body...)
			frame = append(frame, make([]byte, int(pad))...)
		}
		frame = append(frame, '!')
		var f frameState
		var out []byte
		part := make([]byte, 256+16)
		for len(frame) > 0 {
			prefix := f.prefix()
			copy(part, fixtureID[:prefix])
			n := min(len(frame), int(span)+1)
			copy(part[prefix:], frame[:n])
			frame = frame[n:]
			have, err := f.decode(part[:prefix+n], fixtureID)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, part[:have]...)
		}
		if !f.done || f.direct || f.incomplete() || !bytes.Equal(out, append(bytes.Repeat(body, 2), '!')) {
			t.Fatal("payload changed")
		}
	})
}
