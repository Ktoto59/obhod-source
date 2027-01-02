// SPDX-License-Identifier: GPL-3.0-or-later
// Package transport owns outbound resources. Constructors never dial the network.
package transport

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/relay"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

const Timeout = 10 * time.Second

var ErrDenied = errors.New("route blocked")
var ErrNetwork = errors.New("network unsupported by selected outbound")

type DialFunc func(context.Context, string, M.Socksaddr) (net.Conn, error)

type Outbound struct {
	Spec  config.Node
	Dial  DialFunc
	Close func()
}

func Direct(dial DialFunc) *Outbound {
	return &Outbound{Spec: config.Node{ID: "direct", Type: "direct"}, Dial: dial, Close: func() {}}
}
func Plain(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	return relay.Dial(ctx, network, dst.String(), Timeout)
}
func New(n config.Node, path string, dial DialFunc) (*Outbound, error) {
	if !config.ValidHost(n.Server) {
		return nil, config.Invalid(path+".server", "invalid server")
	}
	if n.Port == 0 {
		return nil, config.Invalid(path+".port", "port required")
	}
	if len(n.Username) > 255 || len(n.Password) > 4096 {
		return nil, config.Invalid(path, "credentials too long")
	}
	if n.Type != "vless" && n.Type != "tuic" && n.UUID != "" {
		return nil, config.Invalid(path+".uuid", "wrong protocol")
	}
	if n.Type != "vless" && n.Flow != "" {
		return nil, config.Invalid(path+".flow", "requires VLESS")
	}
	if n.Type != "hysteria2" && n.Hysteria != nil {
		return nil, config.Invalid(path+".hysteria2", "wrong protocol")
	}
	if n.Type != "tuic" && n.TUIC != nil {
		return nil, config.Invalid(path+".tuic", "wrong protocol")
	}
	if n.Type != "shadowsocks" && n.Method != "" {
		return nil, config.Invalid(path+".method", "requires Shadowsocks")
	}
	if n.Type != "anytls" && n.AnyTLS != nil {
		return nil, config.Invalid(path+".anytls", "requires AnyTLS")
	}
	if n.Type != "socks5" && n.Type != "http" && n.Username != "" {
		return nil, config.Invalid(path+".username", "wrong protocol")
	}
	if n.Transport != nil {
		if err := validateStream(n, path+".transport"); err != nil {
			return nil, err
		}
	}
	if n.TLS != nil {
		if n.Type == "socks5" || n.Type == "shadowsocks" {
			return nil, config.Unsupported(path + ".tls")
		}
		if n.Type != "vless" && (n.TLS.PublicKey != "" || n.TLS.ShortID != "") {
			return nil, config.Unsupported(path + ".tls.publicKey")
		}
		if err := validateTLS(n, path); err != nil {
			return nil, err
		}
	}
	if n.Type == "wireguard" || n.Type == "awg" {
		if n.TLS != nil || n.Password != "" {
			return nil, config.Invalid(path, "unexpected TLS or password for WireGuard")
		}
		return newWireGuard(n, path, dial)
	}
	if n.WireGuard != nil {
		return nil, config.Invalid(path+".wireguard", "wrong protocol")
	}
	if n.Type == "vless" {
		return newVLESS(n, path, dial)
	}
	if n.Type == "tuic" || n.Type == "hysteria2" {
		return newQUIC(n, path, dial)
	}
	if n.Type == "anytls" {
		return newAnyTLS(n, path, dial)
	}
	if n.Type == "shadowsocks" || n.Type == "trojan" {
		if n.Password == "" {
			return nil, config.Invalid(path+".password", "password required")
		}
		if n.Type == "shadowsocks" {
			return newShadowsocks(n, path, dial)
		}
		return newTrojan(n, dial), nil
	}
	if n.Type != "socks5" && n.Type != "http" {
		return nil, config.Unsupported(path + ".type")
	}
	if n.Type == "socks5" && (len(n.Password) > 255 || n.Password != "" && n.Username == "") {
		return nil, config.Invalid(path+".password", "invalid SOCKS credentials")
	}
	server := M.ParseSocksaddrHostPort(n.Server, n.Port)
	return &Outbound{Spec: n, Close: func() {}, Dial: func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
		if n.Disabled {
			return nil, ErrDenied
		}
		if network != "tcp" && n.Type == "http" {
			return nil, ErrNetwork
		}
		raw, err := dial(ctx, "tcp", server)
		if err != nil {
			return nil, err
		}
		return Handshake(ctx, raw, func(c net.Conn) (net.Conn, error) {
			if n.Type == "http" {
				stream, err := secure(ctx, c, n)
				if err != nil {
					return nil, err
				}
				return httpConnect(stream, n, dst)
			}
			cmd := socks5.CommandConnect
			target := dst
			if network == "udp" {
				cmd = socks5.CommandUDPAssociate
				target = M.SocksaddrFrom(netip.IPv4Unspecified(), 0)
			}
			r, err := socks.ClientHandshake5(c, cmd, target, n.Username, n.Password)
			if err != nil {
				return nil, err
			}
			if network == "tcp" {
				return c, nil
			}
			// Never retarget packets on receipt of an unsolicited SOCKS UDP response.
			if !r.Bind.IsIP() || r.Bind.Port == 0 {
				return nil, ErrNetwork
			}
			if r.Bind.Addr.IsUnspecified() {
				r.Bind.Addr = M.SocksaddrFromNet(c.RemoteAddr()).Addr
			}
			u, err := dial(ctx, "udp", r.Bind)
			if err != nil {
				return nil, err
			}
			return &fixedUDP{Conn: socks.NewAssociatePacketConn(u, dst, c), dst: dst}, nil
		})
	}}, nil
}

type fixedUDP struct {
	net.Conn
	dst M.Socksaddr
}

func (c *fixedUDP) Write(p []byte) (int, error) {
	_, err := c.Conn.(net.PacketConn).WriteTo(p, c.dst)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// Handshake bounds cancellation even for protocol libraries with no context.
func Handshake(ctx context.Context, c net.Conn, fn func(net.Conn) (net.Conn, error)) (net.Conn, error) {
	cancel := context.AfterFunc(ctx, func() { c.Close() })
	deadline := time.Now().Add(Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	c.SetDeadline(deadline)
	stream, err := fn(c)
	if !cancel() || ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		c.Close()
		if stream != nil {
			stream.Close()
		}
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return stream, nil
}

func httpConnect(c net.Conn, n config.Node, dst M.Socksaddr) (net.Conn, error) {
	auth := ""
	if n.Username != "" || n.Password != "" {
		auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(n.Username+":"+n.Password)) + "\r\n"
	}
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", dst.String(), dst.String(), auth); err != nil {
		return nil, err
	}
	lr := &io.LimitedReader{R: c, N: 32768}
	r := bufio.NewReader(lr)
	resp, err := http.ReadResponse(r, &http.Request{Method: "CONNECT"})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, errors.New("CONNECT status " + strconv.Itoa(resp.StatusCode))
	}
	if r.Buffered() == 0 {
		return c, nil
	}
	return &buffered{c, io.MultiReader(io.LimitReader(r, int64(r.Buffered())), c)}, nil
}

type buffered struct {
	net.Conn
	r io.Reader
}

func (c *buffered) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *buffered) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return c.Close()
}
