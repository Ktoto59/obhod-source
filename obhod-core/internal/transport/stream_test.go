// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/anysession"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/trojan"
	"github.com/anytls/sing-anytls/padding"
	"github.com/sagernet/sing/common/atomic"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

func TestAnyPoolExpiry(t *testing.T) {
	p := &anyPool{min: 1, interval: 5 * time.Millisecond, timeout: 15 * time.Millisecond}
	defer p.close()
	create := func() *anysession.Session {
		client, server := net.Pipe()
		t.Cleanup(func() { server.Close() })
		return anysession.NewClientSession(client, &atomic.TypedValue[*padding.PaddingFactory]{}, logger.NOP())
	}
	first, second := create(), create()
	p.put(first)
	p.put(second)
	deadline := time.Now().Add(2 * time.Second)
	for !first.IsClosed() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !first.IsClosed() || second.IsClosed() {
		t.Fatal("idle session bounds")
	}
	s, err := p.take()
	if err != nil || s != second {
		t.Fatal("missing reusable session")
	}
	p.close()
	p.put(s)
	if !second.IsClosed() {
		t.Fatal("session survived retirement")
	}
	if _, err = p.take(); err == nil {
		t.Fatal("took session from retired pool")
	}
}

func TestBadStreams(t *testing.T) {
	for _, node := range []config.Node{
		{Type: "trojan", Transport: &config.Transport{Type: "http", Host: "peer.test\r\nX-Abuse: a"}},
		{Type: "trojan", Transport: &config.Transport{Type: "ws", Path: "/bad#fragment"}},
		{Type: "socks5", Transport: &config.Transport{Type: "ws"}},
		{Type: "vless", TLS: &config.TLS{}, UUID: testID, Flow: "xtls-rprx-vision", Transport: &config.Transport{Type: "grpc"}},
		{Type: "shadowsocks", Method: "2022-blake3-aes-256-gcm"},
		{Type: "shadowsocks", Method: "none"},
		{Type: "anytls"},
		{Type: "anytls", TLS: &config.TLS{}, AnyTLS: &config.AnyTLS{MinIdle: maxIdleSessions + 1}},
		{Type: "anytls", TLS: &config.TLS{}, AnyTLS: &config.AnyTLS{CheckInterval: "0s"}},
	} {
		node.Server, node.Port = "127.0.0.1", 2024
		if node.Type != "vless" {
			node.Password = "redact-me"
		}
		if out, err := New(node, "$.nodes[0]", Plain); err == nil {
			out.Close()
			t.Errorf("accepted invalid %s stream", node.Type)
		}
	}
}
func TestCanceledTransportHandshake(t *testing.T) {
	for _, proto := range []string{"ws", "http", "grpc"} {
		t.Run(proto, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client, server := net.Pipe()
			defer server.Close()
			started := make(chan struct{})
			node := config.Node{ID: "V", Type: "vless", UUID: testID, Server: "peer.test", Port: 80, Transport: &config.Transport{Type: proto, Path: "service"}}
			out, err := New(node, "$.nodes[0]", func(context.Context, string, M.Socksaddr) (net.Conn, error) { close(started); return client, nil })
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			done := make(chan error, 1)
			go func() { _, e := out.Dial(ctx, "tcp", M.ParseSocksaddr("dst.test:443")); done <- e }()
			<-started
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("handshake succeeded")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("unbounded handshake")
			}
		})
	}
}

func TestTrojanHTTP1Body(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			defer client.Close()
			server.SetDeadline(time.Now().Add(3 * time.Second))
			n := config.Node{ID: "test", Type: "trojan", Server: "peer.test", Port: 8080, Password: "synthetic", Transport: &config.Transport{Type: "http", Host: "transport.test", Path: "stream"}}
			out := newTrojan(n, func(context.Context, string, M.Socksaddr) (net.Conn, error) { return client, nil })
			defer out.Close()
			dst := M.ParseSocksaddr("192.0.2.123:443")
			type response struct {
				conn net.Conn
				err  error
			}
			ready := make(chan response, 1)
			go func() { c, err := out.Dial(t.Context(), network, dst); ready <- response{c, err} }()
			r := bufio.NewReader(server)
			req, err := http.ReadRequest(r)
			if err != nil {
				t.Fatal(err)
			}
			if req.Method != "PUT" || req.URL.Path != "/stream" || req.Host != "transport.test" || req.ContentLength != int64(trojan.KeyLength+5+M.SocksaddrSerializer.AddrPortLen(dst)) {
				t.Fatal("wrong request or missing opener")
			}
			key := trojan.Key(n.Password)
			var auth [trojan.KeyLength]byte
			if _, err = io.ReadFull(req.Body, auth[:]); err != nil || auth != key {
				t.Fatal("first frame is incomplete")
			}
			b, err := io.ReadAll(req.Body)
			req.Body.Close()
			command := byte(trojan.CommandTCP)
			if network == "udp" {
				command = trojan.CommandUDP
			}
			if err != nil || !bytes.HasPrefix(b, []byte{'\r', '\n', command}) || !bytes.HasSuffix(b, trojan.CRLF) {
				t.Fatal("invalid command")
			}
			if _, err = io.WriteString(server, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			got := <-ready
			if got.err != nil {
				t.Fatal(got.err)
			}
			defer got.conn.Close()
			done := make(chan error, 1)
			go func() { _, err := got.conn.Write([]byte("OK")); done <- err }()
			if network == "udp" {
				actual, err := M.SocksaddrSerializer.ReadAddrPort(r)
				if err != nil || actual != dst {
					t.Fatal("duplicate UDP handshake")
				}
				frame := make([]byte, 4)
				if _, err = io.ReadFull(r, frame); err != nil || !bytes.Equal(frame, []byte{0, 2, '\r', '\n'}) {
					t.Fatal("invalid UDP header")
				}
			}
			body := make([]byte, 2)
			if _, err = io.ReadFull(r, body); err != nil || string(body) != "OK" {
				t.Fatal("application payload changed")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func FuzzGRPC(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 3, 10, 1, 'v'})
	f.Add([]byte{0, 0, 0, 0, 2, 10, 128, 128, 128, 128, 128})
	f.Fuzz(func(t *testing.T, b []byte) {
		c := &grpcStream{reader: bufio.NewReader(bytes.NewReader(b))}
		n, _ := io.Copy(io.Discard, c)
		if n > int64(len(b)) {
			t.Fatal("unbounded frame")
		}
	})
}
