// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/budget"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/ruleset"
	"github.com/sagernet/sing/common/domain"
	M "github.com/sagernet/sing/common/metadata"
)

type matcher struct {
	compact *ruleset.Set
	names   *domain.Matcher
	large   domainIndex
	ips     map[netip.Prefix]struct{}
	bits    []int
}

// Large source lists already keep normalized, immutable strings in the
// snapshot. Reuse those strings instead of constructing a second trie and
// its breadth-first build queue. SRS keeps its native succinct index.
type domainIndex map[string]uint8

const (
	matchApex uint8 = 1 << iota
	matchChildren
)

func largeNames(l config.List) bool {
	if len(l.Domains)+len(l.Exact) >= 2048 {
		return true
	}
	n := 0
	for _, s := range l.Domains {
		n += len(s)
	}
	for _, s := range l.Exact {
		n += len(s)
	}
	return n >= 32<<10
}
func indexNames(l config.List) domainIndex {
	idx := make(domainIndex, len(l.Domains)+len(l.Exact))
	for _, s := range l.Exact {
		idx[s] |= matchApex
	}
	for _, s := range l.Domains {
		if strings.HasPrefix(s, ".") {
			idx[s[1:]] |= matchChildren
		} else {
			idx[s] |= matchApex | matchChildren
		}
	}
	return idx
}
func (idx domainIndex) match(s string) bool {
	if idx[s]&matchApex != 0 {
		return true
	}
	for {
		_, rest, ok := strings.Cut(s, ".")
		if !ok {
			return false
		}
		if idx[rest]&matchChildren != 0 {
			return true
		}
		s = rest
	}
}

// The strict first pass of config.Decode already validated types and item
// counts. Allocate the backing array once instead of repeatedly copying
// every string header as encoding/json grows a large source list.
type sourceStrings []string

func (v *sourceStrings) UnmarshalJSON(raw []byte) error {
	n := min(200000, bytes.Count(raw, []byte{'"'})/2)
	values := make([]string, 0, n)
	if err := json.Unmarshal(raw, &values); err != nil {
		return err
	}
	*v = values
	return nil
}

func takeStrings(old []string, more sourceStrings) []string {
	if len(old) == 0 {
		return more
	}
	return append(old, more...)
}

type source struct {
	Version int `json:"version"`
	Rules   []struct {
		Exact    sourceStrings `json:"domain,omitempty"`
		Domains  sourceStrings `json:"domain_suffix,omitempty"`
		CIDRs    sourceStrings `json:"ip_cidr,omitempty"`
		Keywords sourceStrings `json:"domain_keyword,omitempty"`
		Regex    sourceStrings `json:"domain_regex,omitempty"`
	} `json:"rules"`
}

func fingerprint(v any) [32]byte {
	h := sha256.New()
	// The only inputs are typed, validated configurations without maps
	// or custom JSON encoders. These digests never leave the process.
	_ = json.NewEncoder(h).Encode(v)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

func readLists(c *config.Config, prev *snapshot) error {
	if len(c.Lists) == 0 {
		return nil
	}
	left := int(min(config.MaxDocument, budget.Available()/6))
	old := map[string]*config.List{}
	if prev != nil {
		for i := range prev.cfg.Lists {
			l := &prev.cfg.Lists[i]
			old[l.ID] = l
		}
	}
	type check struct {
		file, field string
		size        int
		digest      [32]byte
	}
	var verify []check
	// Only independent strings and digests escape this loop. Reuse the
	// temporary bytes within this operation, never across concurrent saves.
	var scratch []byte
	for i := range c.Lists {
		l := &c.Lists[i]
		path := fmt.Sprintf("$.lists[%d]", i)
		items := len(l.Domains) + len(l.Exact) + len(l.CIDRs) + len(l.Keywords) + len(l.Regex)
		if l.Path == "" {
			if l.SHA256 != "" || l.Format != "" {
				return config.Invalid(path+".sha256", "path required")
			}
			if l.SRS != "" && items > 0 {
				return config.Invalid(path, "inline rules conflict with SRS")
			}
			continue
		}
		if items > 0 || l.SRS != "" {
			return config.Invalid(path, "file and inline entries conflict")
		}
		if l.Format != "" && l.Format != "source" && l.Format != "binary" {
			return config.Unsupported(path + ".format")
		}
		data, err := config.ReadFileInto(l.Path, left, scratch)
		if err != nil {
			return config.Fail(config.Public(err).Code, path+".path", "cannot read list within budget")
		}
		scratch = data
		left -= len(data)
		digest := sha256.Sum256(data)
		if l.SHA256 != "" && l.SHA256 != hex.EncodeToString(digest[:]) {
			return config.Invalid(path+".sha256", "list digest mismatch")
		}
		binary := len(data) >= 4 && string(data[:3]) == "SRS"
		if l.Format != "" && binary != (l.Format == "binary") {
			return config.Invalid(path+".format", "list format mismatch")
		}
		if l.SHA256 == "" && len(c.Lists) > 1 {
			verify = append(verify, check{l.Path, path, len(data), digest})
		}
		if previous := old[l.ID]; previous != nil && previous.SourceDigest == digest && previous.IndexDigest != ([32]byte{}) {
			*l = *previous
			continue
		}
		l.SourceDigest = digest
		l.Format = ""
		if binary {
			l.SRS = base64.StdEncoding.EncodeToString(data)
			l.Path, l.SHA256 = "", ""
			continue
		}
		var src source
		if err := config.Decode(data, &src); err != nil {
			p := config.Public(err)
			p.Path = path + p.Path[1:]
			return p
		}
		if src.Version < 1 || src.Version > 4 {
			return config.Unsupported(path + ".version")
		}
		for _, r := range src.Rules {
			if len(r.Domains)+len(r.Exact)+len(r.CIDRs)+len(r.Keywords)+len(r.Regex) == 0 {
				return config.Invalid(path, "empty subrule")
			}
			l.Domains = takeStrings(l.Domains, r.Domains)
			l.Exact = takeStrings(l.Exact, r.Exact)
			l.CIDRs = takeStrings(l.CIDRs, r.CIDRs)
			l.Keywords = takeStrings(l.Keywords, r.Keywords)
			l.Regex = takeStrings(l.Regex, r.Regex)
		}
		// Journal the actual material used. A later file change cannot alter rollback.
		l.Path = ""
		l.SHA256 = ""
	}
	for _, check := range verify {
		data, err := config.ReadFileInto(check.file, check.size, scratch)
		if err != nil || sha256.Sum256(data) != check.digest {
			return config.Fail("read_failed", check.field+".path", "unversioned list changed during batch read")
		}
		scratch = data
	}
	return nil
}
func normalizeList(l *config.List, path string) error {
	for _, part := range []struct {
		name    string
		entries []string
	}{{"domains", l.Domains}, {"exact", l.Exact}} {
		for i, raw := range part.entries {
			name := config.Domain(raw)
			value := name
			if part.name == "domains" {
				value = strings.TrimPrefix(name, ".")
			}
			if !config.ValidDomain(value) {
				return config.Invalid(fmt.Sprintf("%s.%s[%d]", path, part.name, i), "invalid domain")
			}
			part.entries[i] = name
		}
		slices.Sort(part.entries)
	}
	for i, raw := range l.CIDRs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			if a, e := netip.ParseAddr(raw); e == nil && a.Zone() == "" {
				p = netip.PrefixFrom(a, a.BitLen())
			} else {
				return config.Invalid(fmt.Sprintf("%s.cidrs[%d]", path, i), "invalid prefix")
			}
		}
		if p.Addr().Is4In6() {
			return config.Invalid(path+".cidrs", "use a native IPv4 prefix")
		}
		l.CIDRs[i] = p.Masked().String()
	}
	slices.Sort(l.CIDRs)
	slices.Sort(l.Keywords)
	slices.Sort(l.Regex)
	l.Keywords = slices.Compact(l.Keywords)
	l.Regex = slices.Compact(l.Regex)
	l.Domains = slices.Compact(l.Domains)
	l.Exact = slices.Compact(l.Exact)
	l.CIDRs = slices.Compact(l.CIDRs)
	return nil
}
func buildMatcher(l config.List) *matcher {
	m := &matcher{}
	if largeNames(l) {
		m.large = indexNames(l)
	} else if len(l.Exact)+len(l.Domains) > 0 {
		m.names = domain.NewMatcher(l.Exact, l.Domains, false)
	}
	if len(l.CIDRs) > 0 {
		m.ips = make(map[netip.Prefix]struct{}, len(l.CIDRs))
		for _, s := range l.CIDRs {
			p := netip.MustParsePrefix(s)
			m.ips[p] = struct{}{}
			if !slices.Contains(m.bits, p.Bits()) {
				m.bits = append(m.bits, p.Bits())
			}
		}
	}
	return m
}
func (m *matcher) match(network string, a M.Socksaddr) bool {
	if a.IsDomain() {
		return m.names != nil && m.names.Match(a.Fqdn) || m.large != nil && m.large.match(a.Fqdn) || m.compact.MatchDomain(a.Fqdn)
	}
	for _, b := range m.bits {
		if b <= a.Addr.BitLen() {
			if _, ok := m.ips[netip.PrefixFrom(a.Addr, b).Masked()]; ok {
				return true
			}
		}
	}
	return m.compact.MatchEndpoint(a.Addr, network, a.Port)
}

type compiledRule struct {
	rule config.Rule
	sets []*matcher
}

func (r *compiledRule) transport(network string, port uint16) bool {
	return (r.rule.Network == "" || r.rule.Network == network) &&
		(len(r.rule.Ports) == 0 || slices.Contains(r.rule.Ports, port))
}

func (r *compiledRule) destination(network string, dst M.Socksaddr) bool {
	if r.rule.Private && !(dst.Addr.IsPrivate() || dst.Addr.IsLoopback() || dst.Addr.IsLinkLocalUnicast()) {
		return false
	}
	for _, m := range r.sets {
		if m.match(network, dst) {
			return true
		}
	}
	return len(r.sets) == 0
}
