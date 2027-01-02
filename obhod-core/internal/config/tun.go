// SPDX-License-Identifier: GPL-3.0-or-later
package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"runtime"

	tun "github.com/sagernet/sing-tun"
)

type Tun struct {
	Name       string   `json:"name"`
	Stack      string   `json:"stack"`
	Addresses  []string `json:"addresses"`
	Routes     []string `json:"routes"`
	Exclude    []string `json:"exclude,omitempty"`
	Interfaces []string `json:"interfaces,omitempty"`
	MTU        uint32   `json:"mtu,omitempty"`
	Strict     bool     `json:"strict,omitempty"`
	Table      int      `json:"table,omitempty"`
	Priority   int      `json:"priority,omitempty"`
	Selective  bool     `json:"selective,omitempty"`
	ManageDNS  bool     `json:"manageDns,omitempty"`
	StrictDNS  bool     `json:"strictDns,omitempty"`
}

var interfaceName = regexp.MustCompile("^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,14}$")

// ValidateTun is also used to check the Linux recovery record before cleanup.
func ValidateTun(t *Tun) error {
	if t == nil {
		return Invalid("$.tun", "TUN settings required")
	}
	if !interfaceName.MatchString(t.Name) || t.Name == "lo" {
		return Invalid("$.tun.name", "invalid interface")
	}
	if t.Stack == "" {
		t.Stack = "system"
	}
	if !t.Selective && (t.ManageDNS || t.StrictDNS) {
		return Unsupported("$.tun.manageDns/strictDns")
	}
	if t.Stack != "system" && !(tun.WithGVisor && (t.Stack == "mixed" || t.Stack == "gvisor")) {
		return Unsupported("$.tun.stack")
	}
	if t.MTU == 0 {
		t.MTU = 1500
	}
	if t.MTU < 1280 || t.MTU > 8192 {
		return Invalid("$.tun.mtu", "MTU out of range")
	}
	if len(t.Addresses) == 0 || len(t.Addresses) > 2 || len(t.Routes) == 0 || len(t.Routes) > 4096 || len(t.Exclude) > 4096 {
		return Invalid("$.tun", "addresses and explicit routes required")
	}
	families := map[bool]bool{}
	for i, v := range t.Addresses {
		p, err := netip.ParsePrefix(v)
		a := p.Addr()
		if err != nil || a.Is4In6() || !a.IsPrivate() || !privatePrefix(p) || families[a.Is4()] || !p.Contains(a.Next()) ||
			a.Is4() && (p.Masked().Addr() == a || !p.Contains(a.Next().Next())) {
			return Invalid(fmt.Sprintf("$.tun.addresses[%d]", i), "need a unique private prefix with a gateway")
		}
		families[p.Addr().Is4()] = true
	}
	seenRoutes := make(map[netip.Prefix]bool)
	for _, part := range []struct {
		name   string
		values []string
	}{{"routes", t.Routes}, {"exclude", t.Exclude}} {
		for i, v := range part.values {
			p, err := netip.ParsePrefix(v)
			if err != nil || p.Addr().Is4In6() || p != p.Masked() || !families[p.Addr().Is4()] {
				return Invalid(fmt.Sprintf("$.tun.%s[%d]", part.name, i), "invalid route or address family")
			}
			if seenRoutes[p] {
				return Invalid(fmt.Sprintf("$.tun.%s[%d]", part.name, i), "duplicate or conflicting route")
			}
			seenRoutes[p] = true
		}
	}
	if runtime.GOOS == "linux" {
		if t.Strict || len(t.Exclude) > 0 {
			return Unsupported("$.tun.strict/exclude")
		}
		if t.Table == 0 {
			t.Table = 20593
		}
		if t.Table < 256 || t.Table > 0x7fffffff {
			return Invalid("$.tun.table", "table ID must fit a positive signed 31-bit value")
		}
		if t.Priority == 0 {
			t.Priority = 9150
		}
		if t.Priority < 100 || t.Priority > 32000 {
			return Invalid("$.tun.priority", "priority out of range")
		}
		if len(t.Interfaces) > 32 {
			return Invalid("$.tun.interfaces", "too many interfaces")
		}
		if t.Selective && len(t.Interfaces) == 0 {
			return Invalid("$.tun.interfaces", "select LAN devices explicitly")
		}
		seen := map[string]bool{}
		for _, name := range t.Interfaces {
			if !interfaceName.MatchString(name) || name == t.Name || name == "lo" || seen[name] {
				return Invalid("$.tun.interfaces", "invalid interface")
			}
			seen[name] = true
		}
	} else if t.Selective || len(t.Interfaces) > 0 || t.Table != 0 || t.Priority != 0 {
		return Unsupported("$.tun.interfaces/table/priority")
	}
	return nil
}

func privatePrefix(p netip.Prefix) bool {
	if !p.Addr().Is4() {
		return p.Bits() >= 7
	}
	switch p.Addr().As4()[0] {
	case 10:
		return p.Bits() >= 8
	case 172:
		return p.Bits() >= 12
	case 192:
		return p.Bits() >= 16
	}
	return false
}
