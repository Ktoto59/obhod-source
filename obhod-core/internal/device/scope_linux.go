// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"net/netip"
	"slices"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"go4.org/netipx"
)

// Several rules may select the same list. Union the parent constraints per
// transport before expanding the list, then intersect with each SRS subrule.
// Otherwise repeated references multiply both the nft batch and its memory.
type portCoverage struct {
	all   bool
	ports []uint16
}

type coverage [2]portCoverage

var protocols = [2]string{"tcp", "udp"}

func (c *coverage) add(r *config.Rule) {
	for i, protocol := range protocols {
		if r.Network != "" && r.Network != protocol || c[i].all {
			continue
		}
		if len(r.Ports) == 0 {
			c[i] = portCoverage{all: true}
		} else {
			c[i].ports = append(c[i].ports, r.Ports...)
		}
	}
}

func (c *coverage) normalize() {
	for i := range c {
		slices.Sort(c[i].ports)
		c[i].ports = slices.Compact(c[i].ports)
	}
}

func (p *portCoverage) intersect(ranges [][2]uint16) ([][2]uint16, bool) {
	if p.all {
		return ranges, true
	}
	// Both inputs are sorted; SRS port ranges are already disjoint.
	var ports [][2]uint16
	i := 0
	for _, n := range p.ports {
		if len(ranges) > 0 {
			for i < len(ranges) && n > ranges[i][1] {
				i++
			}
			if i == len(ranges) {
				break
			}
			if n < ranges[i][0] {
				continue
			}
		}
		last := len(ports) - 1
		if last >= 0 && int(ports[last][1])+1 == int(n) {
			ports[last][1] = n
		} else {
			ports = append(ports, [2]uint16{n, n})
		}
	}
	return ports, len(ports) > 0
}

func (a *addressSets) scoped(c *coverage, f config.IPSelector) {
	if a.err != nil {
		return
	}
	var first [][2]uint16
	tcp := false
	for i, protocol := range protocols {
		if f.Network != "" && f.Network != protocol {
			continue
		}
		ports, ok := c[i].intersect(f.Ports)
		if !ok {
			continue
		}
		if protocol == "tcp" {
			first, tcp = ports, true
			continue
		}
		if tcp && slices.Equal(first, ports) {
			a.addSelector(config.IPSelector{Ports: ports, Prefixes: f.Prefixes})
			return
		}
		a.addSelector(config.IPSelector{Network: protocol, Ports: ports, Prefixes: f.Prefixes})
	}
	if tcp {
		a.addSelector(config.IPSelector{Network: "tcp", Ports: first, Prefixes: f.Prefixes})
	}
}

func (a *addressSets) prefixes(c *coverage, values []string) {
	if len(values) == 0 || a.err != nil {
		return
	}
	if c[0].all && c[1].all {
		// Named interval sets are auto-merged by nft.
		for _, v := range values {
			if netip.MustParsePrefix(v).Addr().Is4() {
				a.IPv4 = append(a.IPv4, v)
			} else {
				a.IPv6 = append(a.IPv6, v)
			}
		}
		return
	}
	// Anonymous interval sets must not contain overlapping prefixes.
	var b netipx.IPSetBuilder
	for _, v := range values {
		b.AddPrefix(netip.MustParsePrefix(v))
	}
	set, err := b.IPSet()
	if err != nil {
		a.err = config.Invalid("$.rules", "invalid scoped prefixes")
		return
	}
	a.scoped(c, config.IPSelector{Prefixes: set.Prefixes()})
}
