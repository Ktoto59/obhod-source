// SPDX-License-Identifier: GPL-3.0-or-later
package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func pair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := Dial(t.Context(), "tcp", l.Addr().String(), time.Second*2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	for _, conn := range []net.Conn{c, s} {
		conn.SetDeadline(time.Now().Add(5 * time.Second))
	}
	return c.(*net.TCPConn), s.(*net.TCPConn)
}

func TestHalfClose(t *testing.T) {
	a, b := pair(t)
	c, d := pair(t)
	done := make(chan error, 1)
	go func() { done <- Copy(t.Context(), b, c) }()
	for _, p := range [][2]*net.TCPConn{{a, d}, {d, a}} {
		data := bytes.Repeat([]byte("duplex"), 1024)
		if _, err := p[0].Write(data); err != nil {
			t.Fatal(err)
		}
		if err := p[0].CloseWrite(); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(p[1])
		if err != nil || !bytes.Equal(data, got) {
			t.Fatalf("%d %v", len(got), err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCancelAndTimeout(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		a, b := pair(t)
		c, d := pair(t)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		done := make(chan error, 1)
		go func() { done <- Copy(ctx, b, c) }()
		want := context.DeadlineExceeded
		if !deadline {
			cancel()
			want = context.Canceled
		}
		select {
		case err := <-done:
			if !errors.Is(err, want) {
				t.Error(err)
			}
		case <-time.After(time.Second * 2):
			t.Fatal("relay did not stop")
		}
		cancel()
		for _, peer := range []net.Conn{a, d} {
			if _, err := peer.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("peer open: %v", err)
			}
		}
		conn, err := Dial(ctx, "tcp", a.LocalAddr().String(), time.Second)
		if conn != nil || err == nil {
			t.Fatal("canceled dial succeeded")
		}
	}
}
