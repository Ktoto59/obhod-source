// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"bytes"
	"context"
	"io"
	"net"
	"slices"
	"strings"
	"sync"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/trojan"
	cipher "github.com/sagernet/sing-shadowsocks2/cipher"
	_ "github.com/sagernet/sing-shadowsocks2/shadowaead"
	_ "github.com/sagernet/sing-shadowsocks2/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
)

// Limit the method registry to the five choices offered by Obhod.
var ShadowsocksMethods = []string{"chacha20-ietf-poly1305", "aes-128-gcm", "aes-256-gcm", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"}

func newShadowsocks(n config.Node, path string, dial DialFunc) (*Outbound, error) {
	if !slices.Contains(ShadowsocksMethods, n.Method) {
		return nil, config.Unsupported(path + ".method")
	}
	if strings.HasPrefix(n.Method, "2022-") && strings.Contains(n.Password, ":") {
		return nil, config.Unsupported(path + ".password")
	}
	method, err := cipher.CreateMethod(context.Background(), n.Method, cipher.MethodOptions{Password: n.Password})
	if err != nil {
		return nil, config.Invalid(path+".password", "invalid key for Shadowsocks method")
	}
	server := M.ParseSocksaddrHostPort(n.Server, n.Port)
	return &Outbound{Spec: n, Close: func() {}, Dial: func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
		if n.Disabled {
			return nil, ErrDenied
		}
		raw, err := dial(ctx, network, server)
		if err != nil {
			return nil, err
		}
		if network == "udp" {
			return bufio.NewBindPacketConn(method.DialPacketConn(raw), dst), nil
		}
		// Complete the request (including SS2022 padding) before running
		// concurrent readers. The response depends on the saved request salt.
		return Handshake(ctx, raw, func(c net.Conn) (net.Conn, error) { return method.DialConn(c, dst) })
	}}, nil
}

func newTrojan(n config.Node, dial DialFunc) *Outbound {
	key := trojan.Key(n.Password)
	server := M.ParseSocksaddrHostPort(n.Server, n.Port)
	return &Outbound{Spec: n, Close: func() {}, Dial: func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
		if n.Disabled {
			return nil, ErrDenied
		}
		raw, err := dial(ctx, "tcp", server)
		if err != nil {
			return nil, err
		}
		return Handshake(ctx, raw, func(c net.Conn) (net.Conn, error) {
			if n.TLS == nil && n.Transport != nil && n.Transport.Type == "http" {
				// The reference HTTP/1 peer reads the entire PUT body before
				// handing off the socket. Its Trojan server expects the key
				// in one Read, including with a fragmented first TCP write.
				command := byte(trojan.CommandTCP)
				if network == "udp" {
					command = trojan.CommandUDP
				}
				var first bytes.Buffer
				defer func() { clear(first.Bytes()) }()
				if err := trojan.ClientHandshake(&first, command, key, dst, nil); err != nil {
					return nil, err
				}
				stream, err := http1Tunnel(c, n, first.Bytes())
				if err != nil {
					return nil, err
				}
				if network == "udp" {
					return &trojanPacket{Conn: stream, dst: dst, sent: true}, nil
				}
				return stream, nil
			}
			stream, err := dialStream(ctx, c, n)
			if err != nil {
				return nil, err
			}
			if network == "udp" {
				return &trojanPacket{Conn: stream, key: key, dst: dst}, nil
			}
			if err = trojan.ClientHandshake(stream, trojan.CommandTCP, key, dst, nil); err != nil {
				stream.Close()
				return nil, err
			}
			return stream, nil
		})
	}}
}

type trojanPacket struct {
	net.Conn
	dst    M.Socksaddr
	key    [trojan.KeyLength]byte
	writes sync.Mutex
	sent   bool
}

func (c *trojanPacket) Write(p []byte) (int, error) {
	if len(p) > 65507 {
		return 0, io.ErrShortBuffer
	}
	c.writes.Lock()
	defer c.writes.Unlock()
	head := M.SocksaddrSerializer.AddrPortLen(c.dst) + 4
	if !c.sent {
		head = trojan.KeyLength + 2*head + 1
	}
	packet := buf.NewSize(head + len(p))
	packet.Resize(head, 0)
	copy(packet.Extend(len(p)), p)
	// Both protocol functions consume the packet, even on write errors.
	var err error
	if !c.sent {
		err = trojan.ClientHandshakePacket(c.Conn, c.key, c.dst, packet)
		c.sent = err == nil
	} else {
		err = trojan.WritePacket(c.Conn, packet, c.dst)
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}
func (c *trojanPacket) Read(p []byte) (int, error) {
	b := buf.With(p)
	_, err := trojan.ReadPacket(c.Conn, b)
	return b.Len(), err
}
