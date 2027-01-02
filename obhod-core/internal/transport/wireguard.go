//go:build with_wireguard && with_gvisor

// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	M "github.com/sagernet/sing/common/metadata"
)

const WireGuard = true

type wireDevice interface {
	IpcSet(string) error
	Up() error
	Close()
}
type wireNode struct {
	dial               DialFunc
	spec               config.Node
	endpoint           M.Socksaddr
	addresses, allowed []netip.Prefix
	config             string
	mu                 sync.Mutex
	device             wireDevice
	nic                *wireNIC
	starting           chan struct{}
	closed             bool
}

func keyBytes(raw string) ([]byte, bool) {
	data, err := base64.StdEncoding.Strict().DecodeString(raw)
	return data, err == nil && len(raw) == 44 && len(data) == 32 && !bytes.Equal(data, make([]byte, 32))
}

func newWireGuard(n config.Node, path string, dial DialFunc) (*Outbound, error) {
	if n.Type == "awg" && !AWG {
		return nil, config.Fail("unsupported", path+".type", "requires with_awg build")
	}
	w := &wireNode{dial: dial, spec: n, endpoint: M.ParseSocksaddrHostPort(n.Server, n.Port)}
	if err := w.prepare(path + ".wireguard"); err != nil {
		return nil, err
	}
	return &Outbound{Spec: n, Dial: w.connect, Close: w.close}, nil
}

func (w *wireNode) prepare(path string) error {
	c := w.spec.WireGuard
	if c == nil {
		return config.Invalid(path, "WireGuard parameters required")
	}
	if c.MTU < 576 || c.MTU > 9000 {
		return config.Invalid(path+".mtu", "expected 576 to 9000")
	}
	if c.Keepalive < 0 || c.Keepalive > 65535 {
		return config.Invalid(path+".keepalive", "expected 0 to 65535")
	}
	if c.Family != "dual" && c.Family != "ipv4" {
		return config.Invalid(path+".networkFamily", "expected ipv4 or dual")
	}
	private, ok := keyBytes(c.PrivateKey)
	if !ok {
		return config.Invalid(path+".privateKey", "invalid private key")
	}
	peer, ok := keyBytes(c.PublicKey)
	if !ok {
		return config.Invalid(path+".peerPublicKey", "invalid public key")
	}
	secret, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil || bytes.Equal(peer, secret.PublicKey().Bytes()) {
		return config.Invalid(path+".peerPublicKey", "peer must be distinct")
	}
	if len(c.Addresses) > 16 || len(c.AllowedIPs) > 1024 {
		return config.Fail("resource_limit", path, "too many local or allowed addresses")
	}
	seen := map[netip.Addr]bool{}
	families := map[bool]bool{}
	for i, value := range c.Addresses {
		p, e := netip.ParsePrefix(value)
		if e != nil || p.Addr().Is4In6() || !p.Addr().IsGlobalUnicast() || seen[p.Addr()] {
			return config.Invalid(fmt.Sprintf("%s.addresses[%d]", path, i), "expected unique unicast prefix")
		}
		if c.Family == "ipv4" && p.Addr().Is6() {
			continue
		}
		if p.Addr().Is6() && c.MTU < 1280 {
			return config.Invalid(path+".mtu", "IPv6 requires at least 1280")
		}
		families[p.Addr().Is4()] = true
		seen[p.Addr()] = true
		w.addresses = append(w.addresses, p)
	}
	if len(w.addresses) == 0 {
		return config.Invalid(path+".addresses", "no local address for selected family")
	}
	var text strings.Builder
	fmt.Fprintf(&text, "private_key=%s\n", hex.EncodeToString(private))
	if w.spec.Type == "awg" {
		if err := addAWG(c.AWG, path+".awg", &text); err != nil {
			return err
		}
	} else if c.AWG != nil {
		return config.Invalid(path+".awg", "requires awg")
	}
	fmt.Fprintf(&text, "public_key=%s\n", hex.EncodeToString(peer))
	if c.PSK != "" {
		value, ok := keyBytes(c.PSK)
		if !ok {
			return config.Invalid(path+".preSharedKey", "invalid preshared key")
		}
		fmt.Fprintf(&text, "preshared_key=%s\n", hex.EncodeToString(value))
	}
	fmt.Fprintf(&text, "persistent_keepalive_interval=%d\n", c.Keepalive)
	for i, value := range c.AllowedIPs {
		p, e := netip.ParsePrefix(value)
		if e != nil || p.Addr().Is4In6() {
			return config.Invalid(fmt.Sprintf("%s.allowedIps[%d]", path, i), "invalid peer network")
		}
		if !families[p.Addr().Is4()] {
			continue
		}
		p = p.Masked()
		fmt.Fprintf(&text, "allowed_ip=%s\n", p)
		w.allowed = append(w.allowed, p)
	}
	if len(w.allowed) == 0 {
		return config.Invalid(path+".allowedIps", "no allowed network for selected family")
	}
	w.config = text.String()
	return nil
}

func (w *wireNode) start(ctx context.Context) (*wireNIC, error) {
	for {
		w.mu.Lock()
		if w.closed {
			w.mu.Unlock()
			return nil, net.ErrClosed
		}
		if w.nic != nil {
			nic := w.nic
			w.mu.Unlock()
			return nic, nil
		}
		if ch := w.starting; ch != nil {
			w.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-ch:
				continue
			}
		}
		w.starting = make(chan struct{})
		w.mu.Unlock()
		nic, device, err := w.open(ctx)
		w.mu.Lock()
		closed := w.closed
		if !closed && err == nil {
			w.nic, w.device = nic, device
		}
		close(w.starting)
		w.starting = nil
		w.mu.Unlock()
		if err != nil {
			return nil, err
		}
		if closed {
			device.Close()
			nic.destroy()
			return nil, net.ErrClosed
		}
		return nic, nil
	}
}
func (w *wireNode) open(ctx context.Context) (*wireNIC, wireDevice, error) {
	raw, err := w.dial(ctx, "udp", w.endpoint)
	if err != nil {
		return nil, nil, err
	}
	addr := M.SocksaddrFromNet(raw.RemoteAddr()).AddrPort()
	if !addr.IsValid() || addr.Port() == 0 {
		raw.Close()
		return nil, nil, ErrNetwork
	}
	nic, err := newWireNIC(w.addresses, w.spec.WireGuard.MTU)
	if err != nil {
		raw.Close()
		return nil, nil, err
	}
	link := &wireLink{raw: raw, remote: addr}
	var dev wireDevice
	if w.spec.Type == "awg" {
		dev = startAWG(nic, link)
	} else {
		dev = startWG(nic, link)
	}
	if dev == nil || dev.IpcSet(w.config+"endpoint="+addr.String()+"\n\n") != nil || dev.Up() != nil {
		if dev != nil {
			dev.Close()
		}
		raw.Close()
		nic.destroy()
		return nil, nil, ErrNetwork
	}
	return nic, dev, nil
}

func (w *wireNode) connect(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	if w.spec.Disabled || !dst.IsIP() {
		return nil, ErrDenied
	}
	for _, prefix := range w.allowed {
		if !prefix.Contains(dst.Addr) {
			continue
		}
		nic, err := w.start(ctx)
		if err != nil {
			return nil, err
		}
		return nic.connect(ctx, network, dst.AddrPort())
	}
	return nil, ErrDenied
}

func (w *wireNode) close() {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	d, nic := w.device, w.nic
	w.mu.Unlock()
	if d != nil {
		d.Close()
		nic.destroy()
	}
}
