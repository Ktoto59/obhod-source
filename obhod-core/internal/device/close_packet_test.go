// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	"github.com/miekg/dns"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// EOF is delivered only after the reply writer has entered the transport.
// Close is the sole operation that can release that writer.
type gatedPacket struct {
	N.PacketConn
	wire                 []byte
	target               M.Socksaddr
	entered, eof, closed chan struct{}
	once                 sync.Once
}

func (p *gatedPacket) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	if p.wire != nil {
		_, err := b.Write(p.wire)
		p.wire = nil
		return p.target, err
	}
	select {
	case <-p.entered:
	case <-p.closed:
	}
	close(p.eof)
	return M.Socksaddr{}, io.EOF
}
func (p *gatedPacket) SetReadDeadline(time.Time) error { return nil }
func (p *gatedPacket) WritePacket(b *buf.Buffer, _ M.Socksaddr) error {
	defer b.Release()
	close(p.entered)
	<-p.closed
	return net.ErrClosed
}
func (p *gatedPacket) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

func TestPacketEOFInterruptsReply(t *testing.T) {
	for _, port := range []uint16{3478, 53} {
		dst := M.ParseSocksaddrHostPort("192.0.2.12", port)
		t.Run(dst.String(), func(t *testing.T) {
			p := &gatedPacket{wire: []byte("ping"), target: dst, entered: make(chan struct{}), eof: make(chan struct{}), closed: make(chan struct{})}
			cfg := config.Config{Schema: 1, Revision: "r1", Listen: "127.0.0.1:18080", Final: "direct"}
			if port == 53 {
				up := []config.Upstream{{Protocol: "udp", Server: "127.0.0.1", Port: 15353}}
				cfg.DNS = &config.DNS{Direct: up, Proxy: up}
				q := new(dns.Msg).SetQuestion("lab.test.", dns.TypeA)
				var err error
				p.wire, err = q.Pack()
				if err != nil {
					t.Fatal(err)
				}
			}
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			dial := func(_ context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
				c, s := net.Pipe()
				go func() {
					defer s.Close()
					msg := make([]byte, 1024)
					n, err := s.Read(msg)
					if err != nil {
						return
					}
					msg = msg[:n]
					if port == 53 {
						var q dns.Msg
						if q.Unpack(msg) != nil {
							return
						}
						msg, err = new(dns.Msg).SetReply(&q).Pack()
						if err != nil {
							return
						}
					}
					_, _ = s.Write(msg)
				}()
				return c, nil
			}
			engine, err := core.NewWithDial(raw, persist.File{}, false, dial)
			if err != nil {
				t.Fatal(err)
			}
			defer engine.Close()
			driver := &Driver{engine: engine, dnsWorkers: make(chan struct{}, 1)}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				driver.NewPacketConnectionEx(ctx, p, M.ParseSocksaddr("192.0.2.2:20000"), dst, nil)
			}()
			defer func() {
				p.Close()
				cancel()
				select {
				case <-finished:
					driver.Close()
				case <-time.After(2 * time.Second):
					t.Error("worker stuck during fixture cleanup")
				}
			}()
			select {
			case <-p.eof:
			case <-time.After(2 * time.Second):
				t.Fatal("did not reach the blocked reply barrier")
			}
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("source EOF left the reply writer waiting for Close")
			}
			if driver.udpSources.Load() != 0 || len(driver.dnsWorkers) != 0 || engine.Status(false).UDP != 0 {
				t.Fatal("outstanding packet resources")
			}
		})
	}
}
