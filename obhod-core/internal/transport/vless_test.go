// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/vision"
	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const testID = "fe3666aa-9e0a-4b1c-94bf-9e082837fb05"

type echo struct{}

func (echo) NewConnectionEx(_ context.Context, c net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	defer c.Close()
	io.Copy(c, c)
}
func (echo) NewPacketConnectionEx(_ context.Context, c N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	defer c.Close()
	for {
		options := N.NewReadWaitOptions(c, c)
		p := options.NewPacketBuffer()
		dst, err := c.ReadPacket(p)
		if err != nil {
			p.Release()
			return
		}
		options.PostReturn(p)
		if c.WritePacket(p, dst) != nil {
			return
		}
	}
}
func fixtureCert() tls.Certificate {
	s := httptest.NewTLSServer(nil)
	defer s.Close()
	return s.TLS.Certificates[0]
}
func startEcho(t *testing.T, wrap func(net.Conn) (net.Conn, error), handler func(net.Conn)) uint16 {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if wrap != nil {
			c, err = wrap(c)
			if err != nil {
				return
			}
		}
		handler(c)
	}()
	t.Cleanup(func() {
		l.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("test server did not stop")
		}
	})
	return M.SocksaddrFromNet(l.Addr()).Port
}
func serveTLS(c net.Conn) (net.Conn, error) {
	conn := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{fixtureCert()}})
	return conn, conn.Handshake()
}
func vlessEcho(t *testing.T, n config.Node, network string, wrap func(net.Conn) (net.Conn, error), fail bool) {
	t.Helper()
	server := vless.NewService[int](logger.NOP(), echo{})
	server.UpdateUsers([]int{1}, []string{testID}, []string{n.Flow})
	n.Type = "vless"
	n.ID = "lab"
	n.Server = "127.0.0.1"
	n.Port = startEcho(t, wrap, func(c net.Conn) {
		if n.Flow == vless.FlowVision {
			req, err := vless.ReadRequest(c)
			if err != nil || req.Flow != n.Flow || req.UUID != uuid.FromStringOrNil(testID) {
				return
			}
			if _, err = c.Write([]byte{vless.Version, 0}); err != nil {
				return
			}
			conn, err := vision.NewVisionConn(c, c, req.UUID, logger.NOP())
			if err != nil {
				return
			}
			if req.Command == vmess.CommandMux {
				vmess.HandleMuxConnection(t.Context(), conn, M.Socksaddr{}, echo{})
			} else {
				io.Copy(conn, conn)
			}
			return
		}
		if err := server.NewConnection(t.Context(), c, M.SocksaddrFromNet(c.RemoteAddr()), nil); err != nil && !fail && network == "tcp" {
			t.Log("VLESS server", err)
		}
	})
	o, err := New(n, "node", Plain)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	checkExchange(t, o, network, fail)
}
func checkExchange(t *testing.T, o *Outbound, network string, fail bool) {
	t.Helper()
	c, err := o.Dial(t.Context(), network, M.ParseSocksaddr("lab.test:443"))
	if err != nil {
		if fail {
			return
		}
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	for _, msg := range []string{"first-echo", "second-echo"} {
		_, err = c.Write([]byte(msg))
		var data [4096]byte
		if err == nil {
			var n int
			if network == "udp" {
				n, err = c.Read(data[:])
			} else {
				n, err = io.ReadFull(c, data[:len(msg)])
			}
			if err == nil && string(data[:n]) != msg {
				t.Fatal("bad response")
			}
		}
		if fail {
			if err == nil {
				t.Fatal("authentication unexpectedly succeeded")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}
func TestVLESS(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			vlessEcho(t, config.Node{UUID: testID}, network, nil, false)
			vlessEcho(t, config.Node{UUID: "913f482c-899b-4acc-bda0-793e2fa00e06"}, network, nil, true)
		})
	}
}
func TestVLESSTLS(t *testing.T) {
	for _, flow := range []string{"", vless.FlowVision} {
		t.Run("flow-"+flow, func(t *testing.T) {
			n := config.Node{UUID: testID, Flow: flow, TLS: &config.TLS{Insecure: true, ServerName: "lab.test"}}
			vlessEcho(t, n, "tcp", serveTLS, false)
			n.TLS.Insecure = false
			vlessEcho(t, n, "tcp", serveTLS, true)
		})
	}
}
func TestCancelHandshake(t *testing.T) {
	opened := make(chan struct{})
	closed := make(chan struct{})
	port := startEcho(t, nil, func(c net.Conn) { close(opened); io.Copy(io.Discard, c); close(closed) })
	o, err := New(config.Node{Type: "vless", UUID: testID, Server: "127.0.0.1", Port: port, TLS: &config.TLS{}}, "node", Plain)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { <-opened; cancel() }()
	if c, err := o.Dial(ctx, "tcp", M.ParseSocksaddr("lab.test:443")); err == nil {
		c.Close()
		t.Fatal("not canceled")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("peer still connected")
	}
}
