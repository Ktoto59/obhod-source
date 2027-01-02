// SPDX-License-Identifier: GPL-3.0-or-later
package resolver

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
)

// Check actual UDP responses larger than the normal EDNS payload and keep
// all decoded records while the next request may reuse receive storage.
func TestUDPAnswerOwnership(t *testing.T) {
	dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	q := new(dns.Msg).SetQuestion("response.lab.test.", dns.TypeA)
	q.SetEdns0(65535, false)
	up := config.Upstream{Protocol: "udp", Server: "127.0.0.1", Port: uint16(dst.LocalAddr().(*net.UDPAddr).Port)}
	dial := func(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, target.String())
	}
	done := make(chan error, 1)
	go func() {
		data := make([]byte, 1024)
		for i := 0; i < 64; i++ {
			n, src, err := dst.ReadFromUDPAddrPort(data)
			if err != nil {
				done <- err
				return
			}
			var request dns.Msg
			if err = request.Unpack(data[:n]); err != nil {
				done <- err
				return
			}
			m := new(dns.Msg).SetReply(&request)
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "response.lab.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, byte(i+1))}}
			m.SetEdns0(65535, false)
			n = 13 + i
			if i%8 == 0 {
				n = 60000
			}
			m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: 65001, Data: bytes.Repeat([]byte{byte(i)}, n)}}
			raw, err := m.Pack()
			if err != nil {
				done <- err
				return
			}
			if _, err = dst.WriteToUDPAddrPort(raw, src); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	var replies []*dns.Msg
	for i := 0; i < 64; i++ {
		q.Id = uint16(i + 1)
		r, err := upstream(ctx, up, q, dial)
		if err != nil || !valid(q, r) {
			t.Fatalf("request %d: %v", i, err)
		}
		replies = append(replies, r)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for i, r := range replies {
		if !r.Answer[0].(*dns.A).A.Equal(net.IPv4(192, 0, 2, byte(i+1))) {
			t.Fatalf("address changed at %d", i)
		}
		n := 13 + i
		if i%8 == 0 {
			n = 60000
		}
		if !bytes.Equal(r.IsEdns0().Option[0].(*dns.EDNS0_LOCAL).Data, bytes.Repeat([]byte{byte(i)}, n)) {
			t.Fatalf("EDNS data changed at %d", i)
		}
	}
}
