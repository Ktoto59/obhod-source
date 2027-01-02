//go:build with_wireguard && with_gvisor

// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	tun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
)

type serverSocket struct {
	*net.UDPConn
	remote *net.UDPAddr
}

func (c serverSocket) RemoteAddr() net.Addr { return c.remote }
func (c serverSocket) Read(b []byte) (int, error) {
	for {
		n, from, err := c.ReadFromUDPAddrPort(b)
		if err != nil || from == c.remote.AddrPort() {
			return n, err
		}
	}
}
func (c serverSocket) Write(b []byte) (int, error) { return c.WriteToUDP(b, c.remote) }

func wireKeys(t *testing.T) (string, string) {
	t.Helper()
	secret, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(secret.Bytes()), base64.StdEncoding.EncodeToString(secret.PublicKey().Bytes())
}
func wirePeer(t *testing.T, a *config.AWG, bad bool) (*Outbound, *wireNIC) {
	t.Helper()
	left, lp := wireKeys(t)
	right, rp := wireKeys(t)
	psk, _ := wireKeys(t)
	client := config.Node{ID: "client", Type: "wireguard", Server: "127.0.0.1", WireGuard: &config.WireGuard{
		PrivateKey: left, PublicKey: rp, PSK: psk, Addresses: []string{"10.66.0.2/24", "fd12:123::2/64"},
		AllowedIPs: []string{"10.66.0.1/32", "fd12:123::1/128"}, MTU: 1408, Keepalive: 25, Family: "dual", AWG: a,
	}}
	if a != nil {
		client.Type = "awg"
	}
	if bad {
		client.WireGuard.PSK, _ = wireKeys(t)
	}

	serverUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { serverUDP.Close() })
	client.Port = serverUDP.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	clientUDP, err := net.DialUDP("udp4", nil, serverUDP.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clientUDP.Close() })
	remote := clientUDP.LocalAddr().(*net.UDPAddr)
	peer := &wireNode{spec: config.Node{Type: client.Type, WireGuard: &config.WireGuard{
		PrivateKey: right, PublicKey: lp, PSK: psk, Addresses: []string{"10.66.0.1/24", "fd12:123::1/64"},
		AllowedIPs: []string{"10.66.0.2/32", "fd12:123::2/128"}, MTU: 1408, Family: "dual", AWG: a,
	}}, endpoint: M.SocksaddrFromNet(remote), dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		return serverSocket{serverUDP, remote}, nil
	}}
	if err = peer.prepare("server"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(peer.close)
	nic, err := peer.start(t.Context())
	if err != nil {
		t.Fatal("peer start", err)
	}
	out, err := New(client, "client", func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
		if network != "udp" || dst != M.SocksaddrFromNet(serverUDP.LocalAddr()) {
			return nil, ErrDenied
		}
		return clientUDP, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(out.Close)
	return out, nic
}

func wireExchange(t *testing.T, a *config.AWG) {
	out, nic := wirePeer(t, a, false)
	for _, name := range []string{"10.66.0.3", "fd12:123::3", "unresolved.test"} {
		if c, err := out.Dial(t.Context(), "udp", M.ParseSocksaddrHostPort(name, 1234)); !errors.Is(err, ErrDenied) || c != nil {
			t.Fatal("destination outside peer networks accepted")
		}
	}
	for _, ip := range []netip.Addr{nic.v4, nic.v6} {
		proto := header.IPv4ProtocolNumber
		if ip.Is6() {
			proto = header.IPv6ProtocolNumber
		}
		addr := tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(ip), Port: 8080}
		dst := M.SocksaddrFrom(ip, 8080)
		ln, err := gonet.ListenTCP(nic.stack, addr, proto)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		done := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err == nil {
				defer c.Close()
				c.SetDeadline(time.Now().Add(8 * time.Second))
				_, err = io.CopyN(c, c, 64<<10)
			}
			done <- err
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		tcp, err := out.Dial(ctx, "tcp", dst)
		cancel()
		if err != nil {
			t.Fatal("connect", ip, err)
		}
		defer tcp.Close()
		tcp.SetDeadline(time.Now().Add(8 * time.Second))
		data := bytes.Repeat([]byte("test"), 16384)
		if _, err = tcp.Write(data); err != nil {
			t.Fatal(err)
		}
		result := make([]byte, len(data))
		if _, err = io.ReadFull(tcp, result); err != nil || !bytes.Equal(result, data) {
			t.Fatal("stream", ip, err)
		}
		tcp.Close()
		if err = <-done; err != nil {
			t.Fatal(err)
		}

		listen, err := gonet.DialUDP(nic.stack, &addr, nil, proto)
		if err != nil {
			t.Fatal(err)
		}
		defer listen.Close()
		udp, err := out.Dial(t.Context(), "udp", dst)
		if err != nil {
			t.Fatal(err)
		}
		defer udp.Close()
		udp.SetDeadline(time.Now().Add(4 * time.Second))
		listen.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err = udp.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		n, from, err := listen.ReadFrom(result)
		if err != nil || string(result[:n]) != "hello" {
			t.Fatal("packet", ip, err)
		}
		if _, err = listen.WriteTo([]byte("answer"), from); err != nil {
			t.Fatal(err)
		}
		n, err = udp.Read(result)
		if err != nil || string(result[:n]) != "answer" {
			t.Fatal("response", ip, err)
		}
		udp.Close()
		listen.Close()
		t.Log(ip, "64 KiB TCP and UDP response verified")
	}
	out.Close()
	out.Close()
	if _, err := out.Dial(t.Context(), "tcp", M.SocksaddrFrom(nic.v4, 8080)); !errors.Is(err, net.ErrClosed) {
		t.Fatal("closed outbound reused")
	}
}

func wireBadPSK(t *testing.T, a *config.AWG) {
	out, nic := wirePeer(t, a, true)
	addr := tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(nic.v4), Port: 8080}
	ln, err := gonet.ListenTCP(nic.stack, addr, header.IPv4ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	c, err := out.Dial(ctx, "tcp", M.SocksaddrFrom(nic.v4, 8080))
	if c != nil || err == nil || ctx.Err() == nil {
		t.Fatal("invalid PSK connected or no bounded timeout", err)
	}
}
func TestWireGuard(t *testing.T)         { wireExchange(t, nil) }
func TestWireGuardWrongPSK(t *testing.T) { wireBadPSK(t, nil) }
