// SPDX-License-Identifier: GPL-3.0-or-later
// Package ruleset reads the destination-only part of the sing-box SRS format.
// See common/srs in sing-box 1.13.21 and sing/common/domain in sing v0.8.14.
// It never imports a sing-box application package or maps private set layouts.
package ruleset

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/sagernet/sing/common/domain"
	"go4.org/netipx"
)

type Set struct {
	names       []*domain.Matcher
	keywords    []string
	expressions []*regexp.Regexp
	ips         *netipx.IPSet
	Prefixes    []string
	Selectors   []config.IPSelector
	scopedIPs   []*netipx.IPSet
	Count       int
	Bytes       int64
}

func (s *Set) MatchDomain(name string) bool {
	if s == nil {
		return false
	}
	for _, m := range s.names {
		if m.Match(name) {
			return true
		}
	}
	for _, part := range s.keywords {
		if strings.Contains(name, part) {
			return true
		}
	}
	for _, re := range s.expressions {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}
func (s *Set) MatchIP(addr netip.Addr) bool { return s != nil && s.ips != nil && s.ips.Contains(addr) }

// MatchEndpoint keeps the network, ports and IP set of each subrule
// together. Taking their independent unions would capture unrelated flows.
func (s *Set) MatchEndpoint(addr netip.Addr, network string, port uint16) bool {
	if s == nil {
		return false
	}
	if s.MatchIP(addr) {
		return true
	}
	if network != "tcp" && network != "udp" {
		return false
	}
	for i, f := range s.Selectors {
		if f.Network != "" && f.Network != network || !s.scopedIPs[i].Contains(addr) {
			continue
		}
		if len(f.Ports) == 0 {
			return true
		}
		for _, pair := range f.Ports {
			if pair[0] <= port && port <= pair[1] {
				return true
			}
		}
	}
	return false
}

func (s *Set) patterns(path string, keywords, expressions []string) error {
	if len(s.keywords)+len(keywords) > 256 || len(s.expressions)+len(expressions) > 128 {
		return config.Fail("resource_limit", path, "too many patterns")
	}
	for i, word := range keywords {
		if word == "" || len(word) > 253 || !utf8.ValidString(word) {
			return config.Invalid(fmt.Sprintf("%s.domain_keyword[%d]", path, i), "invalid keyword")
		}
		s.keywords = append(s.keywords, word)
		s.Bytes += int64(len(word)) + 32
	}
	for i, raw := range expressions {
		invalid := config.Invalid(fmt.Sprintf("%s.domain_regex[%d]", path, i), "invalid or oversized RE2 pattern")
		if len(raw) == 0 || len(raw) > 512 {
			return invalid
		}
		tree, err := syntax.Parse(raw, syntax.Perl)
		if err != nil {
			return invalid
		}
		// Avoid expanding nested counted repeats into an unbounded program.
		if complexity(tree) > 1024 {
			return invalid
		}
		re, err := regexp.Compile(raw)
		if err != nil {
			return invalid
		}
		s.expressions = append(s.expressions, re)
		s.Bytes += int64(complexity(tree))*192 + 1024
	}
	s.Count += len(keywords) + len(expressions)
	return nil
}
func complexity(re *syntax.Regexp) int {
	cost := len(re.Rune) + 1
	for _, sub := range re.Sub {
		cost += complexity(sub)
		if cost > 1024 {
			return 1025
		}
	}
	if re.Op == syntax.OpRepeat {
		cost *= max(re.Min, re.Max, 1)
	}
	return min(cost, 1025)
}
func Patterns(path string, kw, re []string) (*Set, error) {
	s := new(Set)
	return s, s.patterns(path, kw, re)
}

type cursor struct {
	data []byte
	at   int
}

func (c *cursor) take(n int) []byte {
	if n < 0 || n > len(c.data)-c.at {
		return nil
	}
	out := c.data[c.at : c.at+n]
	c.at += n
	return out
}
func (c *cursor) one() int {
	b := c.take(1)
	if b == nil {
		return -1
	}
	return int(b[0])
}
func (c *cursor) count(limit int) int {
	n, size := binary.Uvarint(c.data[c.at:])
	if size <= 0 || n > uint64(limit) {
		return -1
	}
	c.at += size
	return int(n)
}

func (c *cursor) network(f *config.IPSelector) bool {
	count := c.count(2)
	for i := 0; i < count; i++ {
		network := string(c.take(c.count(3)))
		if network != "tcp" && network != "udp" || network == f.Network {
			return false
		}
		f.Network = network
	}
	if count == 2 {
		f.Network = ""
	}
	return count > 0
}

func (c *cursor) ports(f *config.IPSelector, ranges bool) bool {
	n := c.count(256 - len(f.Ports))
	for i := 0; i < n; i++ {
		if !ranges {
			v := c.take(2)
			if v == nil {
				return false
			}
			p := binary.BigEndian.Uint16(v)
			f.Ports = append(f.Ports, [2]uint16{p, p})
			continue
		}
		first, last, ok := strings.Cut(string(c.take(c.count(11))), ":")
		if !ok {
			return false
		}
		if first == "" {
			first = "0"
		}
		if last == "" {
			last = "65535"
		}
		lo, err1 := strconv.ParseUint(first, 10, 16)
		hi, err2 := strconv.ParseUint(last, 10, 16)
		if err1 != nil || err2 != nil || hi < lo {
			return false
		}
		f.Ports = append(f.Ports, [2]uint16{uint16(lo), uint16(hi)})
	}
	return n > 0
}

// nft interval sets require disjoint elements.
func mergePorts(pairs [][2]uint16) [][2]uint16 {
	slices.SortFunc(pairs, func(a, b [2]uint16) int { return int(a[0]) - int(b[0]) })
	result := pairs[:0]
	for _, pair := range pairs {
		last := len(result) - 1
		if last >= 0 && int(pair[0]) <= int(result[last][1])+1 {
			result[last][1] = max(result[last][1], pair[1])
		} else {
			result = append(result, pair)
		}
	}
	return result
}
func (c *cursor) words() []byte {
	n := c.count((len(c.data) - c.at) / 8)
	if n <= 0 {
		return nil
	}
	return c.take(n * 8)
}
func bit(data []byte, i int) bool {
	return i >= 0 && i/8 < len(data) && data[(i/8)^7]&(1<<(i&7)) != 0
}
func padding(data []byte, n int) bool {
	if len(data) != (n+63)/64*8 {
		return false
	}
	for i := n; i < len(data)*8; i++ {
		if bit(data, i) {
			return false
		}
	}
	return true
}

// Check every boundary before handing the original compact trie to sing. A
// malformed child range must not cause a panic later in the packet handler.
func (c *cursor) domains(s *Set) bool {
	start := c.at
	if c.one() != 0 {
		return false
	}
	leaves, edges := c.words(), c.words()
	labels := c.take(c.count(len(c.data) - c.at))
	count := len(labels) + 1
	if count < 2 || !padding(edges, 2*count-1) || !padding(leaves, count) || bit(leaves, 0) {
		return false
	}
	pos, child, depth, end := 0, 0, 0, 0
	for node := 0; node < count; node++ {
		if node > child || depth > 255 {
			return false
		}
		terminal := bit(leaves, node)
		if !terminal && bit(edges, pos) {
			return false
		}
		if node > 0 && (labels[node-1] == '\r' || labels[node-1] == '\n') && (!terminal || !bit(edges, pos)) {
			return false
		}
		if terminal {
			s.Count++
		}
		previous := -1
		for !bit(edges, pos) {
			if child >= len(labels) {
				return false
			}
			ch := labels[child]
			if int(ch) <= previous {
				return false
			}
			switch {
			case ch == '\n', ch == '\r':
				if node == 0 || ch == '\r' && labels[node-1] != '.' {
					return false
				}
			case ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9', ch == '.', ch == '_', ch == '-':
			default:
				return false
			}
			previous = int(ch)
			child++
			pos++
		}
		pos++
		if node == end {
			end = child
			depth++
		}
	}
	if child != len(labels) || pos != 2*count-1 {
		return false
	}
	reader := bytes.NewReader(c.data[start:c.at])
	m, err := domain.ReadMatcher(reader)
	if err != nil || reader.Len() != 0 {
		return false
	}
	s.names = append(s.names, m)
	return true
}
func (c *cursor) address() (netip.Addr, bool) {
	size := c.count(16)
	if size != 4 && size != 16 {
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(c.take(size))
	return a, ok && !a.Is4In6()
}
func (c *cursor) ranges(b *netipx.IPSetBuilder, s *Set, budget int64) bool {
	if c.one() != 1 {
		return false
	}
	raw := c.take(8)
	if raw == nil {
		return false
	}
	n := binary.BigEndian.Uint64(raw)
	if n == 0 || n > 200000 || int64(n)*320 > budget-s.Bytes {
		return false
	}
	for range n {
		from, ok := c.address()
		if !ok {
			return false
		}
		to, ok := c.address()
		if !ok || from.BitLen() != to.BitLen() || from.Compare(to) > 0 {
			return false
		}
		r := netipx.IPRangeFrom(from, to)
		b.AddRange(r)
	}
	s.Count += int(n)
	s.Bytes += int64(n) * 320
	return true
}

func Parse(path, encoded string, available int64) (*Set, error) {
	bad := config.Invalid(path, "malformed or incomplete SRS")
	limit := config.Fail("resource_limit", path, "SRS exceeds preparation budget")
	if len(encoded) > config.MaxDocument || available <= 2*int64(len(encoded)) {
		return nil, limit
	}
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(data) < 5 || string(data[:3]) != "SRS" {
		return nil, bad
	}
	if data[3] < 1 || data[3] > 4 {
		return nil, config.Unsupported(path + ".version")
	}
	original := bytes.NewReader(data[4:])
	zr, err := zlib.NewReader(original)
	if err != nil {
		return nil, bad
	}
	budget := available - 2*int64(len(encoded))
	maxRaw := min(budget/6, config.MaxDocument)
	raw, err := io.ReadAll(io.LimitReader(zr, maxRaw+1))
	closeErr := zr.Close()
	if int64(len(raw)) > maxRaw {
		return nil, limit
	}
	if err != nil || closeErr != nil || original.Len() != 0 {
		return nil, bad
	}
	c := cursor{data: raw}
	result := &Set{Bytes: int64(len(raw))*2 + int64(len(encoded))}
	var ips netipx.IPSetBuilder
	scopedPrefixes := 0
	rules := c.count(4096)
	if rules <= 0 {
		return nil, bad
	}
	for i := 0; i < rules; i++ {
		field := fmt.Sprintf("%s.rules[%d]", path, i)
		switch c.one() {
		case 0:
		case 1:
			return nil, config.Unsupported(field + ".logical")
		default:
			return nil, bad
		}
		seen := uint32(0)
		var ruleIPs netipx.IPSetBuilder
		var selector config.IPSelector
		for {
			item := c.one()
			if item < 0 {
				return nil, bad
			}
			if item == 255 {
				if seen == 0 {
					return nil, bad
				}
				switch c.one() {
				case 0:
				case 1:
					return nil, config.Unsupported(field + ".invert")
				default:
					return nil, bad
				}
				break
			}
			if item >= 32 {
				return nil, config.Unsupported(field + ".item")
			}
			flag := uint32(1) << item
			if seen&flag != 0 {
				return nil, bad
			}
			seen |= flag
			switch item {
			case 1:
				if !c.network(&selector) {
					return nil, bad
				}
			case 2:
				if !c.domains(result) {
					return nil, bad
				}
			case 3, 4:
				n := c.count(256)
				if n <= 0 {
					return nil, bad
				}
				values := make([]string, 0, n)
				for range n {
					v := c.take(c.count(512))
					if len(v) == 0 {
						return nil, bad
					}
					values = append(values, string(v))
				}
				if item == 3 {
					err = result.patterns(field, values, nil)
				} else {
					err = result.patterns(field, nil, values)
				}
				if err != nil {
					return nil, err
				}
			case 6:
				if !c.ranges(&ruleIPs, result, budget) {
					return nil, bad
				}
			case 9, 10:
				if !c.ports(&selector, item == 10) {
					return nil, bad
				}
			default:
				return nil, config.Unsupported(fmt.Sprintf("%s.item[%d]", field, item))
			}
			if result.Count > 1000000 || result.Bytes > budget || len(result.names) > 128 {
				return nil, limit
			}
		}
		// Network and destination ports are AND conditions. Never flatten
		// them into an unconditional domain or IP match. DNS cannot decide
		// a future transport port, so refuse scoped domain rules explicitly.
		scoped := seen&(1<<1|1<<9|1<<10) != 0
		if scoped && (seen&(1<<2|1<<3|1<<4) != 0 || seen&(1<<6) == 0) {
			return nil, config.Unsupported(field + ".destination")
		}
		if seen&(1<<6) != 0 {
			set, err := ruleIPs.IPSet()
			if err != nil {
				return nil, bad
			}
			if !scoped {
				ips.AddSet(set)
				continue
			}
			result.Bytes += 256 + int64(len(selector.Ports))*64
			if result.Bytes > budget || len(result.Selectors) >= 128 {
				return nil, limit
			}
			selector.Ports = mergePorts(selector.Ports)
			for _, r := range set.Ranges() {
				var buf [2 * 128]netip.Prefix
				parts := r.AppendPrefixes(buf[:0])
				scopedPrefixes += len(parts)
				result.Bytes += int64(len(parts)) * 160
				if scopedPrefixes > 4096 || result.Bytes > budget {
					return nil, limit
				}
				selector.Prefixes = append(selector.Prefixes, parts...)
			}
			result.Selectors = append(result.Selectors, selector)
			result.scopedIPs = append(result.scopedIPs, set)
		}
	}
	if c.at != len(raw) || result.Count == 0 {
		return nil, bad
	}
	result.ips, err = ips.IPSet()
	if err != nil {
		return nil, bad
	}
	for _, r := range result.ips.Ranges() {
		// Expand only the ranges needed by nftables, with a bound for adversarial ranges.
		var buf [2 * 128]netip.Prefix
		parts := r.AppendPrefixes(buf[:0])
		result.Bytes += int64(len(parts)) * 96
		if result.Bytes > budget || len(result.Prefixes)+len(parts) > 200000 {
			return nil, limit
		}
		for _, p := range parts {
			result.Prefixes = append(result.Prefixes, p.String())
		}
	}
	return result, nil
}
