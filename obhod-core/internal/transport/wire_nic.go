//go:build with_wireguard && with_gvisor

// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	tun "github.com/sagernet/sing-tun"
)

// wireNIC is private to a single outbound. It never creates an OS interface.
type wireNIC struct {
	stack    *stack.Stack
	endpoint *channel.Endpoint
	mtu      int
	v4, v6   netip.Addr
}

func newWireNIC(addresses []netip.Prefix, mtu int) (*wireNIC, error) {
	ep := channel.New(128, uint32(mtu), "")
	s, err := tun.NewGVisorStackWithOptions(ep, stack.NICOptions{}, false)
	if err != nil {
		ep.Close()
		return nil, err
	}
	nic := &wireNIC{stack: s, endpoint: ep, mtu: mtu}
	if s.SetSpoofing(tun.DefaultNIC, false) != nil || s.SetPromiscuousMode(tun.DefaultNIC, false) != nil {
		nic.destroy()
		return nil, ErrNetwork
	}
	for _, p := range addresses {
		addr := tcpip.ProtocolAddress{AddressWithPrefix: tcpip.AddressWithPrefix{Address: tun.AddressFromAddr(p.Addr()), PrefixLen: p.Bits()}}
		if p.Addr().Is4() {
			nic.v4 = p.Addr()
			addr.Protocol = header.IPv4ProtocolNumber
		} else {
			nic.v6 = p.Addr()
			addr.Protocol = header.IPv6ProtocolNumber
		}
		if e := s.AddProtocolAddress(tun.DefaultNIC, addr, stack.AddressProperties{}); e != nil {
			nic.destroy()
			return nil, ErrNetwork
		}
	}
	return nic, nil
}
func (n *wireNIC) destroy() {
	n.endpoint.Close()
	n.stack.Destroy()
}
func (n *wireNIC) connect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ip, protocol := n.v4, header.IPv4ProtocolNumber
	if dst.Addr().Is6() {
		ip, protocol = n.v6, header.IPv6ProtocolNumber
	}
	if !ip.IsValid() {
		return nil, ErrNetwork
	}
	local := tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(ip)}
	remote := tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(dst.Addr()), Port: dst.Port()}
	switch network {
	case "tcp":
		c, err := gonet.DialTCPWithBind(ctx, n.stack, local, remote, protocol)
		if err != nil {
			return nil, err
		}
		return c, nil
	case "udp":
		c, err := gonet.DialUDP(n.stack, &local, &remote, protocol)
		if err != nil {
			return nil, err
		}
		return c, nil
	default:
		return nil, ErrNetwork
	}
}

type wireTun[E any] struct {
	*wireNIC
	events chan E
	once   sync.Once
}

func (t *wireTun[E]) File() *os.File        { return nil }
func (t *wireTun[E]) Name() (string, error) { return "obhod-userspace", nil }
func (t *wireTun[E]) MTU() (int, error)     { return t.mtu, nil }
func (t *wireTun[E]) BatchSize() int        { return 1 }
func (t *wireTun[E]) Events() <-chan E      { return t.events }
func (t *wireTun[E]) Close() error {
	t.once.Do(func() { close(t.events); t.endpoint.Close() })
	return nil
}
func (t *wireTun[E]) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := t.endpoint.ReadContext(context.Background())
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()
	if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || len(bufs[0])-offset < pkt.Size() {
		return 0, io.ErrShortBuffer
	}
	target := bufs[0][offset:]
	n := 0
	for _, v := range pkt.AsSlices() {
		n += copy(target[n:], v)
	}
	sizes[0] = n
	return 1, nil
}
func (t *wireTun[E]) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if offset < 0 || len(b) <= offset {
			continue
		}
		data := b[offset:]
		var proto tcpip.NetworkProtocolNumber
		switch data[0] >> 4 {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		// The VPN device reuses b immediately. Transfer an independent copy to the stack.
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(data))})
		t.endpoint.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}
