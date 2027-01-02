// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"context"
	"net"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/vision"
	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

func newVLESS(n config.Node, path string, dial DialFunc) (*Outbound, error) {
	key, err := uuid.FromString(n.UUID)
	if err != nil || len(n.UUID) != 36 {
		return nil, config.Invalid(path+".uuid", "VLESS UUID required")
	}
	if n.Username != "" || n.Password != "" {
		return nil, config.Invalid(path+".password", "VLESS uses UUID")
	}
	if n.Flow != "" && (n.Flow != vless.FlowVision || n.TLS == nil || !visionLayout(n.TLS)) {
		return nil, config.Unsupported(path + ".flow")
	}
	client, err := vless.NewClient(n.UUID, n.Flow, logger.NOP())
	if err != nil {
		return nil, config.Invalid(path+".flow", "invalid VLESS flow")
	}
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
			stream, err := dialStream(ctx, c, n)
			if err != nil {
				return nil, err
			}
			if n.Flow == vless.FlowVision {
				command := vmess.CommandTCP
				if network == "udp" {
					command = vmess.CommandMux
				}
				remote := vless.NewConn(stream, key, byte(command), dst, n.Flow)
				secureConn, err := vision.NewVisionConn(remote, stream, key, logger.NOP())
				if err != nil {
					return nil, err
				}
				if _, err = remote.Write(nil); err != nil {
					return nil, err
				}
				if network == "udp" {
					return vmess.NewXUDPConn(secureConn, dst), nil
				}
				return secureConn, nil
			}
			if network == "udp" {
				// The non-early method in this pinned release emits CommandTCP. Only the
				// early XUDP constructor uses CommandMux, as required by the peer.
				return client.DialEarlyXUDPPacketConn(stream, dst)
			}
			result, err := client.DialConn(stream, dst)
			if err != nil {
				stream.Close()
				return nil, err
			}
			return result, nil
		})
	}}, nil
}
