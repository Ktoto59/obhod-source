// SPDX-License-Identifier: GPL-3.0-or-later
package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

type DNS struct {
	Listen    string     `json:"listen,omitempty"`
	Mode      string     `json:"mode,omitempty"`
	Direct    []Upstream `json:"direct"`
	Proxy     []Upstream `json:"proxy"`
	Bootstrap []Upstream `json:"bootstrap,omitempty"`
	FakePath  string     `json:"fakePath,omitempty"`
	IPv6      bool       `json:"ipv6,omitempty"`
	TTL       uint32     `json:"ttl,omitempty"`
	Cache     int        `json:"cache,omitempty"`
}
type Upstream struct {
	Protocol   string `json:"protocol"`
	Server     string `json:"server"`
	Port       uint16 `json:"port"`
	ServerName string `json:"serverName,omitempty"`
	Path       string `json:"path,omitempty"`
}

func (d *DNS) validate(proxy string) error {
	if d.Listen != "" {
		a, err := netip.ParseAddrPort(d.Listen)
		if err != nil || !a.Addr().IsLoopback() || a.Port() < 1024 || d.Listen == proxy {
			return Invalid("$.dns.listen", "unique loopback listener required")
		}
	}
	if d.Mode == "" {
		d.Mode = "single"
	}
	switch d.Mode {
	case "single", "parallel", "balanced", "fallback":
	default:
		return Invalid("$.dns.mode", "unknown resolver mode")
	}
	if d.TTL == 0 {
		d.TTL = 60
	}
	if d.TTL > 86400 || d.Cache < 0 || d.Cache > 4096 {
		return Invalid("$.dns", "DNS bounds exceeded")
	}
	for _, part := range []struct {
		name    string
		servers []Upstream
	}{{"direct", d.Direct}, {"proxy", d.Proxy}, {"bootstrap", d.Bootstrap}} {
		path := "$.dns." + part.name
		bootstrap := part.name == "bootstrap"
		count := len(part.servers)
		if count > 4 || !bootstrap && (d.Mode == "single" && count != 1 || d.Mode != "single" && count < 2) {
			return Invalid(path, "single resolver or pool of 2 to 4 required")
		}
		seen := map[Upstream]bool{}
		for i, v := range part.servers {
			key := fmt.Sprintf("%s[%d]", path, i)
			if !ValidHost(v.Server) || v.Port == 0 || v.ServerName != "" && !ValidHost(v.ServerName) {
				return Invalid(key, "invalid DNS endpoint")
			}
			addr, err := netip.ParseAddr(v.Server)
			if err != nil && (bootstrap || len(d.Bootstrap) == 0) {
				return Invalid(key+".server", "IP or explicit bootstrap required")
			}
			if err == nil {
				ap := netip.AddrPortFrom(addr, v.Port)
				if ap.String() == proxy || ap.String() == d.Listen {
					return Invalid(key, "resolver loop")
				}
			}
			switch v.Protocol {
			case "udp", "tcp":
				if !addr.IsLoopback() || v.ServerName != "" || v.Path != "" {
					return Invalid(key, "plaintext resolvers are loopback-only")
				}
			case "https", "tls":
				if v.Port == 53 {
					return Invalid(key+".port", "invalid encrypted DNS port")
				}
				if v.Protocol == "https" {
					if v.Path == "" {
						v.Path = "/dns-query"
					}
					if _, err := url.ParseRequestURI(v.Path); err != nil || !strings.HasPrefix(v.Path, "/") || strings.ContainsAny(v.Path, "\r\n# ") {
						return Invalid(key+".path", "invalid DoH path")
					}
				} else if v.Path != "" {
					return Invalid(key+".path", "unexpected DoT path")
				}
			default:
				return Unsupported(key + ".protocol")
			}
			if seen[v] {
				return Invalid(key, "duplicate resolver")
			}
			seen[v] = true
			part.servers[i] = v
		}
	}
	return nil
}
