// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
	M "github.com/sagernet/sing/common/metadata"
)

func TestManagedDNSExceptions(t *testing.T) {
	const name = "limited.lab.test"
	denyQUIC := config.Rule{ID: "no-quic", Target: "block", Network: "udp", Ports: []uint16{443}}
	blockWeb := config.Rule{ID: "no-web", Exact: []string{name}, Target: "block", Network: "tcp", Ports: []uint16{443}}
	web := config.Rule{ID: "web", Domains: []string{"lab.test"}, Target: "A", Network: "tcp", Ports: []uint16{443}}
	direct := config.Rule{ID: "dns", Target: "direct", Network: "udp", Ports: []uint16{53}}
	exception := config.Rule{ID: "mail", Target: "direct", Domains: []string{"lab.test"}, Ports: []uint16{25}}
	for _, tc := range []struct {
		label                 string
		rules                 []config.Rule
		resolver, https, mail string
		remember              bool
	}{
		{"port-only", []config.Rule{denyQUIC}, "direct", "direct", "direct", false},
		{"preserve-ip", []config.Rule{direct, {ID: "net", CIDRs: []string{"192.0.2.0/24"}, Target: "B"}}, "direct", "direct", "direct", false},
		{"scoped-block", []config.Rule{blockWeb}, "direct", "block", "direct", true},
		{"explicit-dns", []config.Rule{direct, web}, "direct", "A", "direct", true},
		{"scoped-allow", []config.Rule{exception, web}, "A", "A", "direct", true},
		{"earlier-block", []config.Rule{blockWeb, web}, "A", "block", "direct", true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			c := fixture()
			c.Mode, c.Final, c.Rules = "tun", "direct", tc.rules
			c.Tun = &config.Tun{Name: "labtest", Addresses: []string{"172.19.0.1/30", "fd00::1/126"}, Routes: []string{"0.0.0.0/0", "::/0"}}
			up := []config.Upstream{{Protocol: "tcp", Server: "127.0.0.1", Port: 15053}}
			c.DNS = &config.DNS{FakePath: filepath.Join(t.TempDir(), "fake.db"), Direct: up, Proxy: up, IPv6: true}
			e, _ := start(t, c)
			d := e.current.Load().route("udp", M.Socksaddr{Fqdn: name, Port: 53}, "", true)
			if d.out == nil || d.out.Spec.ID != tc.resolver || (d.keepName || d.out.Spec.ID != "direct") != tc.remember {
				t.Fatalf("wrong resolver or address policy: %+v", d)
			}
			for _, v6 := range []bool{false, true} {
				addr, err := e.fake.Assign(name, v6)
				if err != nil {
					t.Fatal(err)
				}
				for port, want := range map[uint16]string{443: tc.https, 25: tc.mail} {
					f, err := e.Acquire(t.Context(), "tcp", M.SocksaddrFrom(addr, port))
					if want == "block" && errors.Is(err, transport.ErrDenied) {
						continue
					}
					if err != nil {
						t.Fatal(err)
					}
					f.Release()
					if f.node.Spec.ID != want {
						t.Fatalf("ipv6=%t tcp/%d exit %s, want %s", v6, port, f.node.Spec.ID, want)
					}
				}
			}
		})
	}
}
