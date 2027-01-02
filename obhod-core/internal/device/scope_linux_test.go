// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
)

func TestPortsAndPrefixes(t *testing.T) {
	v := config.Config{Lists: []config.List{{ID: "service", CIDRs: []string{
		"192.0.2.0/24", "192.0.2.64/26", "192.0.2.0/25",
	}}}, Rules: []config.Rule{
		{ID: "tcp", Lists: []string{"service"}, Ports: []uint16{65535, 65534, 60000}, Network: "tcp", Target: "main"},
		{ID: "both", Lists: []string{"service"}, Ports: []uint16{60000, 1, 2}, Target: "block"},
		{ID: "ignored", Lists: []string{"service"}, Target: "direct"},
	}}
	want := []string{
		"ip daddr { 192.0.2.0/24 } meta l4proto tcp th dport { 1-2, 60000, 65534-65535 }",
		"ip daddr { 192.0.2.0/24 } meta l4proto udp th dport { 1-2, 60000 }",
	}
	if got := addresses(&v); got.err != nil || !slices.Equal(got.Scoped[0], want) {
		t.Fatalf("wrong union %+v", got)
	}
	if !slices.Equal(v.Rules[0].Ports, []uint16{65535, 65534, 60000}) {
		t.Fatal("modified the active snapshot")
	}
	v.Rules = append(v.Rules, config.Rule{ID: "udp", Lists: []string{"service"}, Network: "udp", Target: "block"})
	want[1] = "ip daddr { 192.0.2.0/24 } meta l4proto udp"
	if got := addresses(&v); got.err != nil || !slices.Equal(got.Scoped[0], want) {
		t.Fatalf("unrestricted UDP must not widen TCP %+v", got)
	}
	v.Rules = append(v.Rules, config.Rule{ID: "all", Lists: []string{"service"}, Target: "main"})
	if got := addresses(&v); got.err != nil || len(got.Scoped[0]) != 0 || !slices.Contains(got.IPv4, "192.0.2.0/24") {
		t.Fatalf("unrestricted reference lost %+v", got)
	}
	// Cross-product of port sets and subrules is limited before an install.
	var a addressSets
	a.scopedBytes = config.MaxDocument - 1
	a.addSelector(config.IPSelector{Network: "tcp", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
	if a.err == nil || config.Public(a.err).Code != "resource_limit" || len(a.Scoped[0]) != 0 {
		t.Fatal("partial selector after budget exhaustion")
	}
}
