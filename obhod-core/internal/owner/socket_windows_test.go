// SPDX-License-Identifier: GPL-3.0-or-later
package owner

import (
	M "github.com/sagernet/sing/common/metadata"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestLocalOwner(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "::1"} {
		l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		peer, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		src, dst := M.AddrPortFromNet(peer.RemoteAddr()), M.AddrPortFromNet(peer.LocalAddr())
		if !strings.EqualFold(From(WithSocket(t.Context(), "tcp", src, dst)), exe) {
			t.Fatal("TCP owner mismatch", host)
		}
		if From(WithSocket(t.Context(), "tcp", src, netip.AddrPortFrom(dst.Addr(), 0))) != "" {
			t.Fatal("wrong peer attributed")
		}
		u, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		if !strings.EqualFold(From(WithSocket(t.Context(), "udp", M.AddrPortFromNet(u.LocalAddr()), dst)), exe) {
			t.Fatal("UDP owner mismatch", host)
		}
	}
}
