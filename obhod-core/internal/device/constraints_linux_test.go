// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
)

func TestParentConstraints(t *testing.T) {
	// An IPv4-only router must drop only the selected IPv6 traffic.
	// The endpoints and ranges are synthetic fixtures, not public services.
	p := policyState{Owner: "A", Tun: config.Tun{Name: "obhod-tun", Interfaces: []string{"br-lan"}}}
	list := config.List{
		ID: "voice", CIDRs: []string{"2001:db8:2::/48"}, Prefixes: []string{"192.0.2.0/24"},
		Selectors: []config.IPSelector{
			{Network: "udp", Ports: [][2]uint16{{19000, 20000}, {50000, 65535}}, Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:3::/48")}},
			{Network: "tcp", Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:4::/48")}},
			{Ports: [][2]uint16{{443, 443}}, Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:5::/48")}},
		},
	}
	outer := config.Rule{ID: "media", Target: "proxy", Network: "udp", Ports: []uint16{65535, 9999, 19000}, Lists: []string{list.ID}, CIDRs: []string{"2001:db8:1::/48"}}
	v := config.Config{Lists: []config.List{list}, Rules: []config.Rule{outer, outer}}
	a := addresses(&v)
	if !slices.Equal(a.IPv4, []string{"198.18.0.0/15"}) || !slices.Equal(a.IPv6, []string{"2001:2::/48"}) {
		t.Errorf("unconditional interception or IPv6 drop for a scoped prefix: %+v", a)
	}
	if !slices.Equal(a.Scoped[1], []string{
		"ip6 daddr { 2001:db8:1::/48 } meta l4proto udp th dport { 9999, 19000, 65535 }",
		"ip6 daddr { 2001:db8:2::/48 } meta l4proto udp th dport { 9999, 19000, 65535 }",
		"ip6 daddr { 2001:db8:3::/48 } meta l4proto udp th dport { 19000, 65535 }",
	}) || !slices.Equal(a.Scoped[0], []string{"ip daddr { 192.0.2.0/24 } meta l4proto udp th dport { 9999, 19000, 65535 }"}) {
		t.Errorf("wrong intersection or duplicate conditions: %v", a.Scoped)
	}
	v.Rules = append(v.Rules, config.Rule{ID: "web", Target: "block", Network: "tcp", Ports: []uint16{443}, Lists: []string{list.ID}})
	b := addresses(&v)
	if !slices.Contains(b.Scoped[1], "ip6 daddr { 2001:db8:5::/48 } meta l4proto tcp th dport { 443 }") {
		t.Error("lost second independent use of the same list")
	}
	if os.Getenv("OBHOD_NFT_TEST") == "1" {
		for _, routes := range [][]string{nil, {"::/0"}} {
			p.Tun.Routes = routes
			cmd := exec.Command("nft", "-c", "-f", "-")
			cmd.Stdin = strings.NewReader(p.filter(a, &b, false))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s: %v", out, err)
			}
		}
	}
}
