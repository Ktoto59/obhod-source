//go:build with_wireguard && with_gvisor

// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
	"github.com/sagernet/wireguard-go/tun"
)

// All datagrams use a single connected socket from the platform dialer, including
// its routing mark or selected physical interface. Roaming to a different peer is disabled.
type wireLink struct {
	raw    net.Conn
	remote netip.AddrPort
	opened atomic.Bool
}

func (b *wireLink) open() (uint16, error) {
	if !b.opened.CompareAndSwap(false, true) {
		return 0, net.ErrClosed
	}
	return M.SocksaddrFromNet(b.raw.LocalAddr()).Port, nil
}
func (b *wireLink) Close() error {
	// BindUpdate first calls Close before it calls Open.
	if b.opened.Load() {
		return b.raw.Close()
	}
	return nil
}
func (b *wireLink) BatchSize() int { return 1 }
func (b *wireLink) SetMark(v uint32) error {
	if v != 0 {
		return ErrDenied
	}
	return nil
}
func (b *wireLink) send(bufs [][]byte, offset int) error {
	for _, p := range bufs {
		if offset < 0 || len(p) < offset {
			return io.ErrShortBuffer
		}
		n, err := b.raw.Write(p[offset:])
		if err != nil {
			return err
		}
		if n != len(p)-offset {
			return io.ErrShortWrite
		}
	}
	return nil
}
func (b *wireLink) read(bufs [][]byte, sizes []int) (int, error) {
	n, err := b.raw.Read(bufs[0])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

type wgBind struct{ *wireLink }

func (b *wgBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	port, err := b.open()
	return []conn.ReceiveFunc{b.recv}, port, err
}
func (b *wgBind) recv(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	n, err := b.read(bufs, sizes)
	if n != 0 {
		eps[0] = &conn.StdNetEndpoint{AddrPort: b.remote}
	}
	return n, err
}
func (b *wgBind) Send(bufs [][]byte, _ conn.Endpoint, offset int) error { return b.send(bufs, offset) }
func (b *wgBind) SetReservedForEndpoint(netip.AddrPort, [3]byte)        {}
func (b *wgBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if s != b.remote.String() {
		return nil, ErrDenied
	}
	return &conn.StdNetEndpoint{AddrPort: b.remote}, nil
}
func startWG(nic *wireNIC, b *wireLink) wireDevice {
	t := &wireTun[tun.Event]{wireNIC: nic, events: make(chan tun.Event)}
	return device.NewDevice(context.Background(), t, &wgBind{b}, device.NewLogger(device.LogLevelSilent, ""), 2)
}
