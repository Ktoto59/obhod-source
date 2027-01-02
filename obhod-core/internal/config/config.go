// SPDX-License-Identifier: GPL-3.0-or-later
// Package config is the on-wire contract, independent of Electron and LuCI.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const Schema = 1
const MaxDocument = 8 << 20

type Config struct {
	Schema   int      `json:"schema"`
	Revision string   `json:"revision"`
	Base     string   `json:"base,omitempty"`
	Listen   string   `json:"listen"`
	Mode     string   `json:"mode,omitempty"`
	Tun      *Tun     `json:"tun,omitempty"`
	DNS      *DNS     `json:"dns,omitempty"`
	LogLevel string   `json:"logLevel,omitempty"`
	Limits   Limits   `json:"limits,omitempty"`
	Nodes    []Node   `json:"nodes,omitempty"`
	Groups   []Group  `json:"groups,omitempty"`
	Lists    []List   `json:"lists,omitempty"`
	Rules    []Rule   `json:"rules,omitempty"`
	Final    string   `json:"final"`
	Revoke   []string `json:"revoke,omitempty"`
}
type Limits struct {
	TCP       int `json:"tcp,omitempty"`
	UDP       int `json:"udp,omitempty"`
	UDPIdle   int `json:"udpIdle,omitempty"`
	MemoryMiB int `json:"memoryMiB,omitempty"`
}
type Node struct {
	ID        string     `json:"id"`
	Type      string     `json:"type"`
	Server    string     `json:"server"`
	Port      uint16     `json:"port"`
	Username  string     `json:"username,omitempty"`
	Password  string     `json:"password,omitempty"`
	Method    string     `json:"method,omitempty"`
	AnyTLS    *AnyTLS    `json:"anytls,omitempty"`
	Hysteria  *Hysteria  `json:"hysteria2,omitempty"`
	TUIC      *TUIC      `json:"tuic,omitempty"`
	Transport *Transport `json:"transport,omitempty"`
	WireGuard *WireGuard `json:"wireguard,omitempty"`
	UUID      string     `json:"uuid,omitempty"`
	Flow      string     `json:"flow,omitempty"`
	TLS       *TLS       `json:"tls,omitempty"`
	Disabled  bool       `json:"disabled,omitempty"`
}
type WireGuard struct {
	PrivateKey string   `json:"privateKey"`
	PublicKey  string   `json:"peerPublicKey"`
	PSK        string   `json:"preSharedKey,omitempty"`
	Addresses  []string `json:"addresses"`
	AllowedIPs []string `json:"allowedIps"`
	MTU        int      `json:"mtu"`
	Keepalive  int      `json:"keepalive,omitempty"`
	Family     string   `json:"networkFamily"`
	AWG        *AWG     `json:"awg,omitempty"`
}
type AWG struct {
	Jc   int    `json:"jc,omitempty"`
	Jmin int    `json:"jmin,omitempty"`
	Jmax int    `json:"jmax,omitempty"`
	S1   int    `json:"s1,omitempty"`
	S2   int    `json:"s2,omitempty"`
	S3   int    `json:"s3,omitempty"`
	S4   int    `json:"s4,omitempty"`
	H1   string `json:"h1,omitempty"`
	H2   string `json:"h2,omitempty"`
	H3   string `json:"h3,omitempty"`
	H4   string `json:"h4,omitempty"`
	I1   string `json:"i1,omitempty"`
	I2   string `json:"i2,omitempty"`
	I3   string `json:"i3,omitempty"`
	I4   string `json:"i4,omitempty"`
	I5   string `json:"i5,omitempty"`
}
type Hysteria struct {
	UpMbps       int    `json:"upMbps,omitempty"`
	DownMbps     int    `json:"downMbps,omitempty"`
	ObfsType     string `json:"obfsType,omitempty"`
	ObfsPassword string `json:"obfsPassword,omitempty"`
}
type TUIC struct {
	Congestion string `json:"congestionControl,omitempty"`
	UDPRelay   string `json:"udpRelayMode,omitempty"`
	ZeroRTT    bool   `json:"zeroRttHandshake,omitempty"`
}
type Transport struct {
	Type string `json:"type"`
	Path string `json:"path,omitempty"`
	Host string `json:"host,omitempty"`
}
type AnyTLS struct {
	CheckInterval string `json:"idleSessionCheckInterval,omitempty"`
	IdleTimeout   string `json:"idleSessionTimeout,omitempty"`
	MinIdle       int    `json:"minIdleSession,omitempty"`
}
type TLS struct {
	ServerName  string `json:"serverName,omitempty"`
	Insecure    bool   `json:"insecure,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	PublicKey   string `json:"publicKey,omitempty"`
	ShortID     string `json:"shortId,omitempty"`
}
type Group struct {
	ID        string   `json:"id"`
	Members   []string `json:"members"`
	Selected  string   `json:"selected"`
	URL       string   `json:"url,omitempty"`
	Interval  string   `json:"interval,omitempty"`
	Tolerance int      `json:"tolerance,omitempty"`
}

// IPSelector is derived only from a validated SRS subrule. Keeping it out of
// JSON ensures both recovery and a live apply use the exact same SRS bytes.
type IPSelector struct {
	Network  string
	Ports    [][2]uint16
	Prefixes []netip.Prefix
}

type List struct {
	// In-memory only. A new source is always read and hashed before reuse.
	SourceDigest [32]byte `json:"-"`
	IndexDigest  [32]byte `json:"-"`
	ID           string   `json:"id"`
	Path         string   `json:"path,omitempty"`
	Format       string   `json:"format,omitempty"`
	SHA256       string   `json:"sha256,omitempty"`
	// The journal retains the exact binary used, independently of the cache.
	SRS       string       `json:"srs,omitempty"`
	Prefixes  []string     `json:"-"`
	Selectors []IPSelector `json:"-"`
	Keywords  []string     `json:"keywords,omitempty"`
	Regex     []string     `json:"regex,omitempty"`
	Domains   []string     `json:"domains,omitempty"`
	Exact     []string     `json:"exact,omitempty"`
	CIDRs     []string     `json:"cidrs,omitempty"`
}
type Rule struct {
	ID        string   `json:"id"`
	Process   string   `json:"process,omitempty"`
	Domains   []string `json:"domains,omitempty"`
	Exact     []string `json:"exact,omitempty"`
	CIDRs     []string `json:"cidrs,omitempty"`
	Private   bool     `json:"private,omitempty"`
	Network   string   `json:"network,omitempty"`
	Ports     []uint16 `json:"ports,omitempty"`
	Lists     []string `json:"lists,omitempty"`
	Target    string   `json:"target"`
	Immediate bool     `json:"immediate,omitempty"`
}

type Problem struct {
	Code   string `json:"code"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

func (p *Problem) Error() string              { return p.Code + " " + p.Path + ": " + p.Reason }
func Fail(code, path, reason string) *Problem { return &Problem{code, path, reason} }
func Invalid(path, reason string) *Problem    { return Fail("invalid_config", path, reason) }
func Unsupported(path string) *Problem {
	return Fail("unsupported", path, "not supported by this build")
}
func Public(err error) *Problem {
	var p *Problem
	if errors.As(err, &p) {
		return p
	}
	return Fail("internal_error", "$", "operation failed")
}

var idPattern = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$")
var fieldPattern = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9_]{0,47}$")

func ID(id string) bool        { return idPattern.MatchString(id) }
func Domain(raw string) string { return strings.TrimSuffix(strings.ToLower(raw), ".") }
func ValidDomain(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	length := 0
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '.' {
			if length == 0 {
				return false
			}
			length = 0
			continue
		}
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
		length++
		if length > 63 {
			return false
		}
	}
	return length != 0
}
func ValidHost(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err == nil {
		return ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast()
	}
	return ValidDomain(Domain(s))
}
func Read(r io.Reader, limit int) ([]byte, error) {
	v, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, Fail("read_failed", "$", "cannot read input")
	}
	if len(v) > limit {
		return nil, Fail("resource_limit", "$", "document exceeds byte limit")
	}
	return v, nil
}
func ReadFile(path string, limit int) ([]byte, error) {
	return ReadFileInto(path, limit, nil)
}

// ReadFileInto may overwrite the entire backing array of scratch. Callers
// must consume the previous result before reusing that buffer.
func ReadFileInto(path string, limit int, scratch []byte) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, Fail("read_failed", "$", "cannot open input")
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil || !i.Mode().IsRegular() {
		return nil, Invalid("$", "regular file required")
	}
	if i.Size() < 0 || i.Size() > int64(limit) {
		return nil, Fail("resource_limit", "$", "document exceeds byte limit")
	}
	n := int(i.Size())
	if scratch == nil || cap(scratch) < n {
		scratch = make([]byte, n)
	}
	b := scratch[:n]
	if _, err = io.ReadFull(f, b); err != nil {
		return nil, Fail("read_failed", "$", "incomplete file")
	}
	var probe [1]byte
	_, e := f.Read(probe[:])
	after, err := f.Stat()
	if e != io.EOF || err != nil || after.Size() != i.Size() || !after.ModTime().Equal(i.ModTime()) {
		return nil, Fail("read_failed", "$", "file changed while reading")
	}
	return b, nil
}

// Reject duplicate, case-folded and null fields before decoding. The standard
// decoder otherwise accepts partial overrides and silently zeroes nulls.
func Decode(data []byte, out any) error {
	if !utf8.Valid(data) {
		return Invalid("$", "invalid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(schemaView(data)))
	d.UseNumber()
	if err := checkJSON(d, reflect.TypeOf(out).Elem(), "$"); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return Invalid("$", "trailing data")
	}
	if err := json.Unmarshal(data, out); err != nil {
		return Invalid("$", "invalid value")
	}
	return nil
}

// The standard decoder verifies syntax. Remember one bit of information per
// string instead of allocating an interface, path and copy of every domain.
// Decoding directly to []string in this pass would silently accept null.
type stringItem bool

func (v *stringItem) UnmarshalJSON(raw []byte) error { *v = len(raw) > 0 && raw[0] == '"'; return nil }

// Bound arrays before json.Unmarshal allocates a backing array of large
// structs. Even a document composed almost entirely of {} must fit on MIPS.
func maxElements(t reflect.Type) int {
	switch t {
	case reflect.TypeFor[Node](), reflect.TypeFor[connection]():
		return 500
	case reflect.TypeFor[Group]():
		return 64
	case reflect.TypeFor[Rule](), reflect.TypeFor[application]():
		return 4096
	case reflect.TypeFor[List](), reflect.TypeFor[localList](), reflect.TypeFor[remoteList](), reflect.TypeFor[prepared]():
		return 256
	case reflect.TypeFor[Upstream]():
		return 4
	case reflect.TypeFor[uint16]():
		return 65535
	default:
		return 200000
	}
}

func checkJSON(d *json.Decoder, t reflect.Type, path string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.String {
		var values []stringItem
		if d.Decode(&values) != nil || values == nil {
			return Invalid(path, "expected array of strings")
		}
		if len(values) > maxStrings {
			return Fail("resource_limit", path, "too many entries")
		}
		for i, ok := range values {
			if !ok {
				return Invalid(fmt.Sprintf("%s[%d]", path, i), "expected string")
			}
		}
		return nil
	}
	token, err := d.Token()
	if err != nil || token == nil {
		return Invalid(path, "malformed JSON or null")
	}
	bad := func() error { return Invalid(path, "expected "+t.Kind().String()) }
	switch t.Kind() {
	case reflect.Struct:
		if token != json.Delim('{') {
			return bad()
		}
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok || !fieldPattern.MatchString(name) {
				return Invalid(path, "invalid field")
			}
			fieldPath := path + "." + name
			if seen[name] {
				return Invalid(fieldPath, "duplicate field")
			}
			seen[name] = true
			var sub reflect.Type
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				if strings.SplitN(f.Tag.Get("json"), ",", 2)[0] == name {
					sub = f.Type
					break
				}
			}
			if sub == nil {
				return Unsupported(fieldPath)
			}
			if err := checkJSON(d, sub, fieldPath); err != nil {
				return err
			}
		}
		if end, err := d.Token(); err != nil || end != json.Delim('}') {
			return Invalid(path, "invalid object")
		}
	case reflect.Slice:
		if token != json.Delim('[') {
			return bad()
		}
		limit := maxElements(t.Elem())
		for i := 0; d.More(); i++ {
			if i >= limit {
				return Fail("resource_limit", path, "too many entries")
			}
			if err := checkJSON(d, t.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		if end, err := d.Token(); err != nil || end != json.Delim(']') {
			return Invalid(path, "invalid array")
		}
	case reflect.Bool:
		if _, ok := token.(bool); !ok {
			return bad()
		}
	case reflect.String:
		if _, ok := token.(string); !ok {
			return bad()
		}
	case reflect.Int, reflect.Int64, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, ok := token.(json.Number)
		if !ok {
			return bad()
		}
		if t.Kind() == reflect.Int || t.Kind() == reflect.Int64 {
			_, err = strconv.ParseInt(string(n), 10, t.Bits())
		} else {
			_, err = strconv.ParseUint(string(n), 10, t.Bits())
		}
		if err != nil {
			return bad()
		}
	default:
		return bad()
	}
	return nil
}

func Parse(raw []byte) (*Config, error) {
	if len(raw) > MaxDocument {
		return nil, Fail("resource_limit", "$", "document too large")
	}
	var c Config
	var kind struct {
		Profile json.RawMessage `json:"profile"`
	}
	if bytes.Contains(raw, []byte(`"profile"`)) && json.Unmarshal(raw, &kind) == nil && kind.Profile != nil {
		var doc ProfileDocument
		if err := Decode(raw, &doc); err != nil {
			return nil, err
		}
		value, err := doc.compile()
		if err != nil {
			return nil, err
		}
		c = value
	} else if err := Decode(raw, &c); err != nil {
		return nil, err
	}
	if c.Schema != Schema {
		return nil, Unsupported("$.schema")
	}
	if !ID(c.Revision) {
		return nil, Invalid("$.revision", "revision ID required")
	}
	if c.Base != "" && !ID(c.Base) {
		return nil, Invalid("$.base", "invalid base ID")
	}
	a, err := netip.ParseAddrPort(c.Listen)
	if err != nil || !a.Addr().IsLoopback() || a.Addr().Zone() != "" || a.Port() < 1024 {
		return nil, Invalid("$.listen", "loopback endpoint with unprivileged port required")
	}
	if c.Mode == "" {
		c.Mode = "local-proxy"
	}
	switch c.Mode {
	case "local-proxy", "system-proxy":
		if c.Tun != nil {
			return nil, Invalid("$.tun", "requires tun mode")
		}
	case "tun":
		if err := ValidateTun(c.Tun); err != nil {
			return nil, err
		}
	default:
		return nil, Unsupported("$.mode")
	}
	if c.LogLevel == "" {
		c.LogLevel = "warn"
	}
	if c.DNS != nil {
		if err := c.DNS.validate(c.Listen); err != nil {
			return nil, err
		}
	}
	if c.Tun != nil && c.Tun.Selective && (c.DNS == nil || c.DNS.FakePath == "" || c.Final != "direct") {
		return nil, Invalid("$.tun.selective", "selective routing requires FakeIP and final direct")
	}
	if c.Tun != nil && c.Tun.Selective {
		if !slices.Contains(c.Tun.Routes, "0.0.0.0/0") || slices.Contains(c.Tun.Routes, "::/0") != c.DNS.IPv6 {
			return nil, Invalid("$.tun.routes", "selective routing needs default routes for all enabled families")
		}
	}
	switch c.LogLevel {
	case "error", "warn", "info", "debug":
	default:
		return nil, Invalid("$.logLevel", "invalid log level")
	}
	l := &c.Limits
	if l.TCP == 0 {
		l.TCP = 256
	}
	if l.UDP == 0 {
		l.UDP = 128
	}
	if l.UDPIdle == 0 {
		l.UDPIdle = 60
	}
	if l.MemoryMiB == 0 {
		l.MemoryMiB = 64
	}
	if l.TCP < 1 || l.TCP > 16384 || l.UDP < 1 || l.UDP > 4096 || l.UDPIdle < 1 || l.UDPIdle > 600 || l.MemoryMiB < 8 || l.MemoryMiB > 4096 {
		return nil, Invalid("$.limits", "limits out of range")
	}
	if len(c.Nodes) > 500 || len(c.Groups) > 64 || len(c.Rules) > 4096 || len(c.Lists) > 256 || len(c.Revoke) > 500 {
		return nil, Fail("resource_limit", "$", "too many objects")
	}
	return &c, nil
}
