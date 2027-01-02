// SPDX-License-Identifier: GPL-3.0-or-later
package proxy

import (
	"context"
	"net"
	"sync"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
)

type Stub struct {
	tcp    net.Listener
	udp    *net.UDPConn
	engine *core.Engine
}

func ListenDNS(e *core.Engine) (*Stub, error) {
	addr := e.Config().DNS.Listen
	fail := config.Fail("listen_failed", "$.dns.listen", "cannot bind DNS listener")
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fail
	}
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(tcp.Addr().(*net.TCPAddr).AddrPort()))
	if err != nil {
		tcp.Close()
		return nil, fail
	}
	return &Stub{tcp, udp, e}, nil
}
func (s *Stub) Close() { s.tcp.Close(); s.udp.Close() }
func (s *Stub) Serve(ctx context.Context) {
	stop := context.AfterFunc(ctx, s.Close)
	defer stop()
	var workers sync.WaitGroup
	admission := make(chan struct{}, 128)
	workers.Go(func() {
		defer s.Close()
		for {
			c, err := s.tcp.Accept()
			if err != nil {
				return
			}
			select {
			case admission <- struct{}{}:
			default:
				c.Close()
				continue
			}
			workers.Go(func() { defer func() { <-admission }(); s.engine.DNSStream(ctx, c) })
		}
	})
	buf := make([]byte, 4096)
	for {
		n, peer, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			break
		}
		select {
		case admission <- struct{}{}:
		default:
			continue
		}
		data := append([]byte(nil), buf[:n]...)
		workers.Go(func() {
			defer func() { <-admission }()
			answer, err := s.engine.DNS(ctx, data, true)
			if err == nil {
				s.udp.WriteToUDPAddrPort(answer, peer)
			}
		})
	}
	s.Close()
	workers.Wait()
}
