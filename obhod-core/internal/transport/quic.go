//go:build with_quic

// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-quic/hysteria"
	"github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	stls "github.com/sagernet/sing/common/tls"
)

const QUIC = true

// QUIC always uses a connected UDP socket opened by the same marked or
// interface-bound dialer as TCP. Never fall back to a new system socket.
type quicDialer struct{ dial DialFunc }

func (d quicDialer) DialContext(ctx context.Context, network string, server M.Socksaddr) (net.Conn, error) {
	if network != "udp" {
		return nil, ErrNetwork
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	return d.dial(ctx, network, server)
}
func (d quicDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, ErrNetwork
}

type quicTLS struct{ cfg *tls.Config }

func (t quicTLS) ServerName() string                   { return t.cfg.ServerName }
func (t quicTLS) SetServerName(s string)               { t.cfg.ServerName = s }
func (t quicTLS) NextProtos() []string                 { return t.cfg.NextProtos }
func (t quicTLS) SetNextProtos(v []string)             { t.cfg.NextProtos = v }
func (t quicTLS) STDConfig() (*tls.Config, error)      { return t.cfg.Clone(), nil }
func (t quicTLS) Client(c net.Conn) (stls.Conn, error) { return tls.Client(c, t.cfg.Clone()), nil }
func (t quicTLS) Clone() stls.Config                   { return quicTLS{t.cfg.Clone()} }

type quicClient interface {
	DialConn(context.Context, M.Socksaddr) (net.Conn, error)
	ListenPacket(context.Context) (net.PacketConn, error)
	CloseWithError(error) error
}

func newQUIC(n config.Node, path string, dial DialFunc) (*Outbound, error) {
	if n.TLS == nil {
		return nil, config.Invalid(path+".tls", "QUIC requires TLS")
	}
	if n.TLS.Fingerprint != "" {
		return nil, config.Unsupported(path + ".tls.fingerprint")
	}
	if n.Password == "" {
		return nil, config.Invalid(path+".password", "password required")
	}
	endpoint := M.ParseSocksaddrHostPort(n.Server, n.Port)
	settings := quicTLS{&tls.Config{ServerName: serverName(n), InsecureSkipVerify: n.TLS.Insecure, MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}}
	var client quicClient
	var err error
	lifetime, cancel := context.WithCancel(context.Background())
	defer func() {
		if client == nil || err != nil {
			cancel()
		}
	}()
	if n.Type == "hysteria2" {
		var opt config.Hysteria
		if n.Hysteria != nil {
			opt = *n.Hysteria
		}
		if opt.UpMbps < 0 || opt.UpMbps > 100000 {
			return nil, config.Invalid(path+".hysteria2.upMbps", "expected 0 to 100000")
		}
		if opt.DownMbps < 0 || opt.DownMbps > 100000 {
			return nil, config.Invalid(path+".hysteria2.downMbps", "expected 0 to 100000")
		}
		if opt.ObfsType != "" && opt.ObfsType != "none" && opt.ObfsType != "salamander" {
			return nil, config.Unsupported(path + ".hysteria2.obfsType")
		}
		if (opt.ObfsType == "salamander") != (opt.ObfsPassword != "") || len(opt.ObfsPassword) > 4096 {
			return nil, config.Invalid(path+".hysteria2.obfsPassword", "password required only for Salamander")
		}
		client, err = hysteria2.NewClient(hysteria2.ClientOptions{Context: lifetime, Dialer: quicDialer{dial}, Logger: logger.NOP(),
			ServerAddress: endpoint, Password: n.Password, TLSConfig: settings, SalamanderPassword: opt.ObfsPassword,
			SendBPS: uint64(opt.UpMbps) * hysteria.MbpsToBps, ReceiveBPS: uint64(opt.DownMbps) * hysteria.MbpsToBps})
	} else {
		var opt config.TUIC
		if n.TUIC != nil {
			opt = *n.TUIC
		}
		id, e := uuid.FromString(n.UUID)
		if e != nil || len(n.UUID) != 36 {
			return nil, config.Invalid(path+".uuid", "TUIC UUID required")
		}
		switch opt.Congestion {
		case "", "cubic", "new_reno", "bbr":
		default:
			return nil, config.Unsupported(path + ".tuic.congestionControl")
		}
		switch opt.UDPRelay {
		case "", "native", "quic":
		default:
			return nil, config.Unsupported(path + ".tuic.udpRelayMode")
		}
		if opt.ZeroRTT {
			settings.cfg.ClientSessionCache = tls.NewLRUClientSessionCache(1)
		}
		client, err = tuic.NewClient(tuic.ClientOptions{Context: lifetime, Dialer: quicDialer{dial}, ServerAddress: endpoint, TLSConfig: settings,
			UUID: id, Password: n.Password, CongestionControl: opt.Congestion, UDPStream: opt.UDPRelay == "quic", ZeroRTTHandshake: opt.ZeroRTT})
	}
	if err != nil {
		return nil, config.Invalid(path, "cannot prepare QUIC client")
	}
	// Session lifetime follows the last lease, never a transient probe context.
	return &Outbound{Spec: n, Close: func() { cancel(); client.CloseWithError(net.ErrClosed) },
		Dial: func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
			if n.Disabled {
				return nil, ErrDenied
			}
			if network == "tcp" {
				return client.DialConn(ctx, dst)
			}
			if network != "udp" {
				return nil, ErrNetwork
			}
			packet, err := client.ListenPacket(ctx)
			if err != nil {
				return nil, err
			}
			return bufio.NewBindPacketConn(packet, dst), nil
		}}, nil
}
