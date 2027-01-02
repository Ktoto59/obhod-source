// SPDX-License-Identifier: GPL-3.0-or-later
package config

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// ProfileDocument is a strict projection of the normalized v6 product profile.
// Electron and LuCI retain the original document, including inactive nodes,
// subscription metadata and platform preferences. No secrets are printed.
type ProfileDocument struct {
	Schema           int            `json:"schema"`
	Revision         string         `json:"revision"`
	Base             string         `json:"base"`
	FakePath         string         `json:"fakePath"`
	Profile          product        `json:"profile"`
	PreparedRuleSets []prepared     `json:"preparedRuleSets"`
	Router           *routerOptions `json:"router"`
}

type product struct {
	Version int          `json:"version"`
	Tunnels []connection `json:"tunnels"`
	Routing routing      `json:"routing"`
}

type routing struct {
	ActiveTunnelID         string        `json:"activeTunnelId"`
	FailoverInterval       string        `json:"failoverInterval"`
	TestURL                string        `json:"testUrl"`
	DNSProtocol            string        `json:"dnsProtocol"`
	DNSServer              string        `json:"dnsServer"`
	DNSPath                string        `json:"dnsPath"`
	TrafficMode            string        `json:"trafficMode"`
	DismissedUpdateVersion string        `json:"dismissedUpdateVersion"`
	UpdateInterval         string        `json:"updateInterval"`
	FailoverTunnelIDs      []string      `json:"failoverTunnelIds"`
	DNSBootstrapServers    []string      `json:"dnsBootstrapServers"`
	LegacyDNSBootstrap     string        `json:"dnsBootstrap,omitempty"`
	PresetIDs              []string      `json:"presetIds"`
	FailoverTolerance      int           `json:"failoverTolerance"`
	ListenPort             uint16        `json:"listenPort"`
	DNSTtl                 uint32        `json:"dnsTtl"`
	FailoverEnabled        bool          `json:"failoverEnabled"`
	DNSResolverEnabled     bool          `json:"dnsResolverEnabled"`
	EnableSystemProxy      bool          `json:"enableSystemProxy"`
	StrictRoute            bool          `json:"strictRoute"`
	EnableDiagnostics      bool          `json:"enableDiagnostics"`
	OnboardingCompleted    bool          `json:"onboardingCompleted"`
	LaunchAtLogin          bool          `json:"launchAtLogin"`
	StartOnLaunch          bool          `json:"startOnLaunch"`
	AutoCheckUpdates       bool          `json:"autoCheckUpdates"`
	LocalLists             []localList   `json:"localLists"`
	RemoteLists            []remoteList  `json:"remoteLists"`
	ApplicationRules       []application `json:"applicationRules"`
}

type connection struct {
	ID                       string   `json:"id"`
	Type                     string   `json:"type"`
	Name                     string   `json:"name"`
	Server                   string   `json:"server"`
	Username                 string   `json:"username"`
	UUID                     string   `json:"uuid"`
	Password                 string   `json:"password"`
	Method                   string   `json:"method"`
	Flow                     string   `json:"flow"`
	ServerName               string   `json:"serverName"`
	Fingerprint              string   `json:"fingerprint"`
	RealityPublicKey         string   `json:"realityPublicKey"`
	RealityShortID           string   `json:"realityShortId"`
	TransportType            string   `json:"transportType"`
	TransportPath            string   `json:"transportPath"`
	TransportHost            string   `json:"transportHost"`
	ObfsType                 string   `json:"obfsType"`
	ObfsPassword             string   `json:"obfsPassword"`
	CongestionControl        string   `json:"congestionControl"`
	UdpRelayMode             string   `json:"udpRelayMode"`
	IdleSessionCheckInterval string   `json:"idleSessionCheckInterval"`
	IdleSessionTimeout       string   `json:"idleSessionTimeout"`
	PrivateKey               string   `json:"privateKey"`
	PeerPublicKey            string   `json:"peerPublicKey"`
	PreSharedKey             string   `json:"preSharedKey"`
	EndpointHost             string   `json:"endpointHost"`
	NetworkFamily            string   `json:"networkFamily"`
	H1                       string   `json:"h1"`
	H2                       string   `json:"h2"`
	H3                       string   `json:"h3"`
	H4                       string   `json:"h4"`
	I1                       string   `json:"i1"`
	I2                       string   `json:"i2"`
	I3                       string   `json:"i3"`
	I4                       string   `json:"i4"`
	I5                       string   `json:"i5"`
	ServerPort               uint16   `json:"serverPort"`
	EndpointPort             uint16   `json:"endpointPort"`
	TLSEnabled               bool     `json:"tlsEnabled"`
	RealityEnabled           bool     `json:"realityEnabled"`
	Insecure                 bool     `json:"insecure"`
	ZeroRttHandshake         bool     `json:"zeroRttHandshake"`
	UpMbps                   int      `json:"upMbps"`
	DownMbps                 int      `json:"downMbps"`
	MinIdleSession           int      `json:"minIdleSession"`
	MTU                      int      `json:"mtu"`
	Keepalive                int      `json:"keepalive"`
	Jc                       int      `json:"jc"`
	Jmin                     int      `json:"jmin"`
	Jmax                     int      `json:"jmax"`
	S1                       int      `json:"s1"`
	S2                       int      `json:"s2"`
	S3                       int      `json:"s3"`
	S4                       int      `json:"s4"`
	Addresses                []string `json:"addresses"`
	DNS                      []string `json:"dns"`
	AllowedIps               []string `json:"allowedIps"`
}

type localList struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Enabled *bool    `json:"enabled"`
	Domains []string `json:"domains"`
	Cidrs   []string `json:"cidrs"`
}

type remoteList struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	URL     string `json:"url"`
	Kind    string `json:"kind"`
	Enabled *bool  `json:"enabled"`
}

type application struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	Action      string `json:"action"`
	Enabled     *bool  `json:"enabled"`
	NeedsReview bool   `json:"needsReview"`
}

type prepared struct {
	Scope  string `json:"scope"`
	ID     string `json:"id"`
	Path   string `json:"path"`
	Format string `json:"format"`
	Sha256 string `json:"sha256"`
}

type routerOptions struct {
	Interfaces            []string `json:"interfaces"`
	DNSUpstreams          []string `json:"dnsUpstreams"`
	BootstrapDoH          []string `json:"bootstrapDoH"`
	ManageDNS             bool     `json:"manageDns"`
	StrictDNS             bool     `json:"strictDns"`
	IPv6                  bool     `json:"ipv6"`
	DisableQuic           bool     `json:"disableQuic"`
	DownloadListsViaProxy bool     `json:"downloadListsViaProxy"`
	DNSPoolMode           string   `json:"dnsPoolMode"`
}

func (d *ProfileDocument) compile() (Config, error) {
	p := d.Profile
	r := p.Routing
	c := Config{Schema: d.Schema, Revision: d.Revision, Base: d.Base, Mode: r.TrafficMode, Listen: fmt.Sprintf("127.0.0.1:%d", r.ListenPort), Final: "direct", LogLevel: "error"}
	if p.Version != 6 {
		return c, Unsupported("$.profile.version")
	}
	if r.EnableDiagnostics {
		c.LogLevel = "info"
	}
	if d.Router == nil {
		c.Limits = Limits{TCP: 2048, UDP: 512, MemoryMiB: 512}
	} else {
		c.Mode = "tun"
		if !r.EnableDiagnostics {
			c.LogLevel = "warn"
		}
	}
	if c.Mode == "" {
		return c, Invalid("$.profile.routing.trafficMode", "required")
	}
	target := r.ActiveTunnelID
	selected := []string{target}
	if r.FailoverEnabled {
		selected = r.FailoverTunnelIDs
		if len(selected) < 2 {
			return c, Invalid("$.profile.routing.failoverTunnelIds", "two members required")
		}
		start := target
		if !slices.Contains(selected, start) {
			start = selected[0]
		}
		target = "obhod-auto"
		c.Groups = []Group{{ID: target, Members: selected, Selected: start, URL: r.TestURL, Interval: r.FailoverInterval, Tolerance: r.FailoverTolerance}}
	} else if r.TestURL != "" {
		c.Groups = []Group{{ID: "obhod-manual", Members: selected, Selected: target, URL: r.TestURL, Interval: "5m"}}
	}
	ids := map[string]bool{}
	for i, t := range p.Tunnels {
		path := fmt.Sprintf("$.profile.tunnels[%d]", i)
		if !ID(t.ID) || ids[t.ID] || t.ID == "direct" || t.ID == "block" || t.ID == "obhod-auto" || t.ID == "obhod-manual" {
			return c, Invalid(path+".id", "unique connection ID required")
		}
		ids[t.ID] = true
		if !slices.Contains(selected, t.ID) {
			continue
		}
		n, err := t.node(path)
		if err != nil {
			return c, err
		}
		c.Nodes = append(c.Nodes, n)
	}
	if !ids[r.ActiveTunnelID] {
		return c, Invalid("$.profile.routing.activeTunnelId", "selected node is absent")
	}
	if c.Mode == "tun" {
		t := &Tun{Name: "obhod-tun", Stack: "system", MTU: 1500, Addresses: []string{"172.19.0.1/30"}, Routes: []string{"0.0.0.0/0"}}
		c.Tun = t
		if o := d.Router; o != nil {
			if len(o.Interfaces) == 0 || slices.Contains(o.Interfaces, "lo") {
				return c, Invalid("$.router.interfaces", "LAN interfaces required")
			}
			t.Interfaces = o.Interfaces
			t.Selective = true
			t.ManageDNS = o.ManageDNS
			t.StrictDNS = o.StrictDNS
			if o.IPv6 {
				t.Addresses = append(t.Addresses, "fdfe:dcba:9876::1/126")
				t.Routes = append(t.Routes, "::/0")
			}
			if o.DisableQuic {
				c.Rules = append(c.Rules, Rule{ID: "disable-quic", Network: "udp", Ports: []uint16{443}, Target: "block"})
			}
		} else {
			t.Strict = r.StrictRoute
			for _, ip := range []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"} {
				t.Exclude = append(t.Exclude, ip+"/32")
			}
		}
	}
	dns, err := d.dns()
	if err != nil {
		return c, err
	}
	c.DNS = dns
	if c.Mode == "tun" && dns.FakePath == "" {
		return c, Invalid("$.fakePath", "TUN requires persistent DNS mappings")
	}
	c.Rules = append(c.Rules, Rule{ID: "private", Private: true, Target: "direct"})
	if d.Router != nil && len(r.ApplicationRules) > 0 {
		return c, Unsupported("$.profile.routing.applicationRules")
	}
	for i, a := range r.ApplicationRules {
		path := fmt.Sprintf("$.profile.routing.applicationRules[%d]", i)
		if a.Enabled == nil {
			return c, Invalid(path+".enabled", "required")
		}
		if c.Mode != "tun" || !*a.Enabled {
			continue
		}
		dest := target
		if a.Action == "direct" {
			dest = "direct"
		} else if a.Action != "proxy" {
			return c, Invalid(path+".action", "unknown action")
		}
		if a.Path == "" {
			return c, Invalid(path+".path", "path required")
		}
		c.Rules = append(c.Rules, Rule{ID: "app-" + a.ID, Process: a.Path, Target: dest})
	}
	for i, l := range r.LocalLists {
		if l.Enabled == nil {
			return c, Invalid(fmt.Sprintf("$.profile.routing.localLists[%d].enabled", i), "required")
		}
		if !*l.Enabled || len(l.Domains)+len(l.Cidrs) == 0 {
			continue
		}
		c.Rules = append(c.Rules, Rule{ID: "local-" + l.ID, Domains: l.Domains, CIDRs: l.Cidrs, Target: target})
	}
	files := map[string]prepared{}
	for i, l := range d.PreparedRuleSets {
		key := l.Scope + "-" + l.ID
		if !ID(key) || l.Path == "" || files[key].Path != "" || l.Format != "source" && l.Format != "binary" {
			return c, Invalid(fmt.Sprintf("$.preparedRuleSets[%d]", i), "valid prepared list required")
		}
		files[key] = l
	}
	keys := []string{}
	for _, id := range r.PresetIDs {
		keys = append(keys, "preset-"+id)
	}
	for i, l := range r.RemoteLists {
		if l.Enabled == nil {
			return c, Invalid(fmt.Sprintf("$.profile.routing.remoteLists[%d].enabled", i), "required")
		}
		if *l.Enabled {
			keys = append(keys, "remote-"+l.ID)
		}
	}
	for _, key := range keys {
		file, ok := files[key]
		if !ok {
			return c, Invalid("$.preparedRuleSets", "missing selected list")
		}
		c.Lists = append(c.Lists, List{ID: key, Format: file.Format, Path: file.Path, SHA256: file.Sha256})
		delete(files, key)
	}
	if len(files) > 0 {
		return c, Invalid("$.preparedRuleSets", "unexpected prepared list")
	}
	if len(keys) > 0 {
		c.Rules = append(c.Rules, Rule{ID: "external", Lists: keys, Target: target})
	}
	return c, nil
}

func (t connection) node(path string) (Node, error) {
	n := Node{ID: t.ID, Type: t.Type, Server: t.Server, Port: t.ServerPort, Username: t.Username, Password: t.Password, UUID: t.UUID, Flow: t.Flow}
	if t.TransportType != "" && t.TransportType != "none" {
		if t.Type != "trojan" && t.Type != "vless" {
			return n, Unsupported(path + ".transportType")
		}
		switch t.TransportType {
		case "ws", "grpc", "http":
		default:
			return n, Unsupported(path + ".transportType")
		}
		n.Transport = &Transport{Type: t.TransportType, Path: t.TransportPath, Host: t.TransportHost}
	}
	switch t.Type {
	case "wireguard", "awg":
		n.Server, n.Port = t.EndpointHost, t.EndpointPort
		n.WireGuard = &WireGuard{PrivateKey: t.PrivateKey, PublicKey: t.PeerPublicKey, PSK: t.PreSharedKey, Addresses: t.Addresses, AllowedIPs: t.AllowedIps,
			MTU: t.MTU, Keepalive: t.Keepalive, Family: t.NetworkFamily}
		if t.Type == "awg" {
			n.WireGuard.AWG = &AWG{Jc: t.Jc, Jmin: t.Jmin, Jmax: t.Jmax, S1: t.S1, S2: t.S2, S3: t.S3, S4: t.S4, H1: t.H1, H2: t.H2, H3: t.H3, H4: t.H4, I1: t.I1, I2: t.I2, I3: t.I3, I4: t.I4, I5: t.I5}
		}
	case "socks5", "http", "vless", "trojan":
	case "shadowsocks":
		n.Method = t.Method
	case "hysteria2":
		n.Hysteria = &Hysteria{UpMbps: t.UpMbps, DownMbps: t.DownMbps, ObfsType: t.ObfsType, ObfsPassword: t.ObfsPassword}
	case "tuic":
		n.TUIC = &TUIC{Congestion: t.CongestionControl, UDPRelay: t.UdpRelayMode, ZeroRTT: t.ZeroRttHandshake}
	case "anytls":
		n.AnyTLS = &AnyTLS{CheckInterval: t.IdleSessionCheckInterval, IdleTimeout: t.IdleSessionTimeout, MinIdle: t.MinIdleSession}
	default:
		return n, Unsupported(path + ".type")
	}
	if t.TLSEnabled {
		n.TLS = &TLS{ServerName: t.ServerName, Insecure: t.Insecure}
		if t.Type != "http" && t.Type != "tuic" && t.Type != "hysteria2" {
			n.TLS.Fingerprint = t.Fingerprint
		}
	}
	if t.RealityEnabled {
		if n.TLS == nil || t.RealityPublicKey == "" || t.Type != "vless" {
			return n, Invalid(path+".realityEnabled", "VLESS TLS and public key required")
		}
		n.TLS.PublicKey = t.RealityPublicKey
		n.TLS.ShortID = t.RealityShortID
	}
	return n, nil
}

func pin(server Upstream) Upstream {
	if server.Protocol == "https" && server.Port == 443 && server.Path == "/dns-query" {
		switch server.Server {
		case "1.1.1.1", "1.0.0.1":
			server.ServerName = "cloudflare-dns.com"
		case "8.8.8.8", "8.8.4.4":
			server.ServerName = "dns.google"
		}
	}
	return server
}
func doh(server string) Upstream {
	return pin(Upstream{Protocol: "https", Server: server, Port: 443, Path: "/dns-query"})
}
func (d *ProfileDocument) dns() (*DNS, error) {
	r := d.Profile.Routing
	// OpenWrt 0.1.20-r13 retained the old single-IP field alongside the
	// authoritative Bootstrap DoH pool. Do not silently use a default if
	// a legacy profile has no explicit, validated replacement.
	if r.LegacyDNSBootstrap != "" && (d.Router == nil || len(d.Router.BootstrapDoH) == 0) {
		return nil, Invalid("$.profile.routing.dnsBootstrap", "save an explicit Bootstrap DoH pool first")
	}
	opts := &DNS{Direct: []Upstream{doh("1.1.1.1")}, Proxy: []Upstream{doh("8.8.8.8")}, TTL: r.DNSTtl, Cache: 512, FakePath: d.FakePath}
	addrs := r.DNSBootstrapServers
	if r.DNSResolverEnabled {
		ep := Upstream{Protocol: r.DNSProtocol, Server: r.DNSServer, Port: 853}
		if ep.Protocol == "https" {
			ep.Port = 443
			ep.Path = r.DNSPath
		}
		opts.Proxy = []Upstream{pin(ep)}
	}
	if o := d.Router; o != nil {
		opts.Listen = "127.0.0.1:1053"
		opts.IPv6 = o.IPv6
		opts.FakePath = "/etc/obhod/native-fake.db"
		if len(o.BootstrapDoH) > 0 {
			addrs = o.BootstrapDoH
		}
		if r.DNSResolverEnabled {
			opts.Mode = o.DNSPoolMode
			if opts.Mode != "" && opts.Mode != "single" {
				opts.Proxy = nil
				for i, raw := range o.DNSUpstreams {
					bad := Invalid(fmt.Sprintf("$.router.dnsUpstreams[%d]", i), "invalid encrypted DNS endpoint")
					u, err := url.Parse(raw)
					if err != nil || u.User != nil || u.Fragment != "" || u.Hostname() == "" || strings.ContainsAny(raw, "\r\n ") {
						return nil, bad
					}
					ep := Upstream{Protocol: u.Scheme, Server: strings.ToLower(u.Hostname()), Port: 853}
					switch u.Scheme {
					case "https":
						ep.Port = 443
						ep.Path = u.EscapedPath()
						if ep.Path == "" || ep.Path == "/" {
							ep.Path = "/dns-query"
						}
						if u.RawQuery != "" {
							ep.Path += "?" + u.RawQuery
						}
					case "tls":
						if u.Path != "" && u.Path != "/" || u.RawQuery != "" {
							return nil, bad
						}
					default:
						return nil, bad
					}
					if u.Port() != "" {
						v, e := strconv.ParseUint(u.Port(), 10, 16)
						if e != nil || v == 0 {
							return nil, bad
						}
						ep.Port = uint16(v)
					}
					if ip := net.ParseIP(ep.Server); ip != nil && ip.IsLoopback() && ep.Port == 1053 {
						return nil, bad
					}
					opts.Proxy = append(opts.Proxy, pin(ep))
				}
			}
			opts.Direct = slices.Clone(opts.Proxy)
		}
	}
	if len(addrs) == 0 {
		return nil, Invalid("$.profile.routing.dnsBootstrapServers", "bootstrap addresses required")
	}
	for _, ip := range addrs {
		e := doh(ip)
		if e.ServerName == "" {
			return nil, Invalid("$.profile.routing.dnsBootstrapServers", "unrecognized bootstrap provider")
		}
		opts.Bootstrap = append(opts.Bootstrap, e)
	}
	return opts, nil
}
