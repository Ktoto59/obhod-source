// SPDX-License-Identifier: GPL-3.0-or-later
// Package device is the sole owner of a Native TUN and its routing resources.
package device

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/owner"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/proxy"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/relay"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const WithGVisor = tun.WithGVisor

type Driver struct {
	dnsWorkers chan struct{}
	udpSources atomic.Int32
	Runtime    string
	policy     *policyState
	engine     *core.Engine
	dialer     net.Dialer
	cancel     context.CancelFunc
	cleanup    []func()
	options    tun.Options
	mu         sync.Mutex
	stopped    bool
	wg         sync.WaitGroup
}

func (d *Driver) Dial(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	return d.dialer.DialContext(ctx, network, dst.String())
}
func (d *Driver) Start(parent context.Context, e *core.Engine) (err error) {
	d.engine = e
	d.dnsWorkers = make(chan struct{}, 64)
	d.dialer.Timeout = transport.Timeout
	ctx, cancel := context.WithCancel(parent)
	d.cancel = cancel
	defer func() {
		if err != nil {
			d.Close()
		}
	}()
	spec := e.Config().Tun
	if _, err := net.InterfaceByName(spec.Name); err == nil {
		return config.Fail("tun_busy", "$.tun.name", "interface already exists")
	}
	finder := control.NewDefaultInterfaceFinder()
	if err = finder.Update(); err != nil {
		return config.Fail("tun_failed", "$.tun", "cannot list interfaces")
	}
	options := tun.Options{Name: spec.Name, MTU: spec.MTU, StrictRoute: spec.Strict, Logger: logger.NOP(), InterfaceFinder: finder}
	split := func(items []string) (a, b []netip.Prefix) {
		for _, v := range items {
			p := netip.MustParsePrefix(v)
			if p.Addr().Is4() {
				a = append(a, p)
			} else {
				b = append(b, p)
			}
		}
		return
	}
	options.Inet4Address, options.Inet6Address = split(spec.Addresses)
	options.Inet4RouteAddress, options.Inet6RouteAddress = split(spec.Routes)
	options.Inet4RouteExcludeAddress, options.Inet6RouteExcludeAddress = split(spec.Exclude)
	d.options = options
	if err = d.platform(spec); err != nil {
		return err
	}
	dev, err := tun.New(d.options)
	if err != nil {
		return config.Fail("tun_failed", "$.tun", "cannot create TUN, check driver and privileges")
	}
	d.cleanup = append(d.cleanup, func() { dev.Close() })
	if err = d.addresses(spec); err != nil {
		return err
	}
	if err = dev.Start(); err != nil {
		return config.Fail("tun_failed", "$.tun", "cannot bring up TUN")
	}
	stack, err := tun.NewStack(spec.Stack, tun.StackOptions{Context: ctx, Tun: dev, TunOptions: d.options, UDPTimeout: time.Minute, ICMPTimeout: 10 * time.Second, Handler: d, Logger: logger.NOP(), InterfaceFinder: finder})
	if err != nil {
		return config.Fail("tun_failed", "$.tun.stack", "cannot initialize network stack")
	}
	d.cleanup = append(d.cleanup, func() { stack.Close() })
	if err = stack.Start(); err != nil {
		return config.Fail("tun_failed", "$.tun.stack", "cannot start network stack")
	}
	return d.routes(spec)
}
func (d *Driver) Close() {
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		return
	}
	d.stopped = true
	d.mu.Unlock()
	if d.cancel != nil {
		d.cancel()
	}
	for i := len(d.cleanup) - 1; i >= 0; i-- {
		d.cleanup[i]()
	}
	d.wg.Wait()
}
func (d *Driver) begin() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return false
	}
	d.wg.Add(1)
	return true
}
func (d *Driver) PrepareConnection(network string, source, destination M.Socksaddr, _ tun.DirectRouteContext, _ time.Duration) (tun.DirectRouteDestination, error) {
	if network != "tcp" && network != "udp" {
		return nil, tun.ErrDrop
	}
	return nil, nil
}
func (d *Driver) NewConnectionEx(ctx context.Context, c net.Conn, source, dst M.Socksaddr, done N.CloseHandlerFunc) {
	if done != nil {
		defer done(nil)
	}
	defer c.Close()
	if !d.begin() {
		return
	}
	defer d.wg.Done()
	ctx = owner.WithSocket(ctx, "tcp", source.AddrPort(), dst.AddrPort())
	if dst.Port == 53 && d.engine.Config().DNS != nil {
		select {
		case d.dnsWorkers <- struct{}{}:
			defer func() { <-d.dnsWorkers }()
		default:
			return
		}
		d.engine.DNSStream(ctx, c)
		return
	}
	f, err := d.engine.Acquire(ctx, "tcp", dst)
	if err != nil {
		return
	}
	defer f.Release()
	upstream, err := f.Dial()
	if err != nil {
		return
	}
	relay.Copy(f.Context, c, upstream)
}
func (d *Driver) NewPacketConnectionEx(ctx context.Context, c N.PacketConn, source, dst M.Socksaddr, done N.CloseHandlerFunc) {
	if done != nil {
		defer done(nil)
	}
	closeSource := sync.OnceFunc(func() { c.Close() })
	defer closeSource()
	if !d.begin() {
		return
	}
	defer d.wg.Done()
	ctx = owner.WithSocket(ctx, "udp", source.AddrPort(), dst.AddrPort())
	// Bound idle senders and DNS-only sources independently of active leases.
	n := d.udpSources.Add(1)
	defer d.udpSources.Add(-1)
	if int(n) > d.engine.Config().Limits.UDP {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	var queries sync.WaitGroup
	defer queries.Wait()
	sessions := proxy.NewSessions(ctx, d.engine)
	defer sessions.Close()
	stop := context.AfterFunc(ctx, closeSource)
	defer func() {
		// Interrupt pending writes before joining readers and DNS workers.
		// Source EOF can arrive without cancellation from the parent.
		stop()
		cancel()
		closeSource()
	}()
	var output sync.Mutex
	// Both system and gVisor use sing's UDP NAT, which can transfer its
	// packet buffer directly. Do not park a second 64 KiB at every source.
	waiter, ok := c.(N.PacketReadWaiter)
	var scratch *buf.Buffer
	if !ok || waiter.InitializeReadWaiter(N.ReadWaitOptions{}) {
		scratch = buf.NewSize(65535)
		defer scratch.Release()
	}
	idle := 10 * time.Second
	for {
		c.SetReadDeadline(time.Now().Add(idle))
		var target M.Socksaddr
		var err error
		p := scratch
		if p == nil {
			p, target, err = waiter.WaitReadPacket()
		} else {
			p.Reset()
			target, err = c.ReadPacket(p)
		}
		if err != nil {
			if p != scratch {
				p.Release()
			}
			return
		}
		reply := func(data []byte) error {
			output.Lock()
			defer output.Unlock()
			if err := ctx.Err(); err != nil {
				return err
			}
			// The stack consumes the bytes synchronously. As wraps the reader's slice
			// without taking a pooled buffer or sharing it with subsequent writes.
			return c.WritePacket(buf.As(data), target)
		}
		if target.Port == 53 && d.engine.Config().DNS != nil {
			// A slow DNS server must not block STUN from the same source port.
			select {
			case d.dnsWorkers <- struct{}{}:
				data := bytes.Clone(p.Bytes())
				queries.Go(func() {
					defer func() { <-d.dnsWorkers }()
					if wire, err := d.engine.DNS(ctx, data, true); err == nil && ctx.Err() == nil {
						reply(wire)
					}
				})
			default:
			}
		} else {
			idle = time.Duration(d.engine.Config().Limits.UDPIdle) * time.Second
			sessions.Send(target, p.Bytes(), reply)
		}
		// Send consumes synchronously. DNS workers keep only their own
		// copy; a rejected DNS request also returns the packet immediately.
		if p != scratch {
			p.Release()
		}
	}
}
