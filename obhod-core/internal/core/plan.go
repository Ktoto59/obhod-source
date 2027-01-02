// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/budget"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/owner"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/resolver"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/ruleset"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
	M "github.com/sagernet/sing/common/metadata"
)

type resource struct {
	*transport.Outbound
	refs atomic.Int64
}

func resourceOf(o *transport.Outbound) *resource {
	r := &resource{Outbound: o}
	r.refs.Store(1)
	return r
}
func (r *resource) release() {
	if r.refs.Add(-1) == 0 {
		r.Close()
	}
}

type snapshot struct {
	cfg        *config.Config
	generation uint64
	digest     [32]byte
	// View into our own committed active document. Never populated from
	// arbitrary recovery input. A lease does not retain this snapshot.
	listJSON   []byte
	nodes      map[string]*resource
	selected   map[string]*choice
	sets       map[[32]byte]*matcher
	rules      []compiledRule
	apps       bool
	checkFlows bool
	footprint  int64
	resolver   *resolver.Service
	dnsContext context.Context
	stopDNS    context.CancelFunc
}
type Plan struct {
	Changes []string `json:"changes,omitempty"`
	Restart []string `json:"restart,omitempty"`
	Peak    int64    `json:"estimatedBytes"`
}

func (s *snapshot) release() {
	if s.stopDNS != nil {
		s.stopDNS()
	}
	if s.resolver != nil {
		s.resolver.Retire()
	}
	for _, r := range s.nodes {
		r.release()
	}
}

type routeDecision struct {
	out       *resource
	immediate bool
	keepName  bool
}

// Only a matching name rule requires identity across a scoped direct DNS
// answer. Other answers must retain real addresses for CIDR matching.
func (s *snapshot) protectedName(dst M.Socksaddr) bool {
	for i := range s.rules {
		r := &s.rules[i]
		if r.rule.Target != "direct" && len(r.sets) != 0 && r.destination("udp", dst) {
			return true
		}
	}
	return false
}

func (s *snapshot) route(network string, dst M.Socksaddr, process string, dns bool) routeDecision {
	id := s.cfg.Final
	var decision routeDecision
	managed := dns && s.cfg.DNS != nil && s.cfg.DNS.FakePath != ""
	// Legacy DNS policy gives domain/list matches priority over application
	// exceptions. Ordinary traffic follows the user's explicit rule order.
	passes := 1
	if dns && s.apps {
		passes = 2
	}
match:
	for pass := 0; pass < passes; pass++ {
		for i := range s.rules {
			r := &s.rules[i]
			if passes == 2 && (pass == 1) != (r.rule.Process != "") {
				continue
			}
			// A DNS question does not specify the transport or port of the
			// eventual flow. Preserve the name so Acquire can decide again
			// using that flow's actual endpoint and the current snapshot.
			scoped := managed && (r.rule.Network != "" || len(r.rule.Ports) != 0)
			covers := r.transport(network, dst.Port)
			if !covers && !(scoped && len(r.sets) != 0) {
				continue
			}
			if !r.destination(network, dst) {
				continue
			}
			if r.rule.Process != "" {
				if process == "" && r.rule.Target != "direct" {
					return routeDecision{immediate: r.rule.Immediate}
				}
				if !strings.EqualFold(r.rule.Process, process) {
					continue
				}
			}
			if scoped && (r.rule.Target == "direct" || r.rule.Target == "block") {
				// A port-specific direct or block policy applies to the
				// question only if it also covers UDP/53. Preserve the
				// name across a direct answer for all the other ports.
				if !covers {
					if r.rule.Target == "block" {
						decision.keepName = true
					}
					continue
				}
				if r.rule.Target == "direct" {
					decision.keepName = decision.keepName || s.protectedName(dst)
				}
			}
			id, decision.immediate = r.rule.Target, r.rule.Immediate
			break match
		}
	}
	if choice, ok := s.selected[id]; ok {
		id = choice.state.Load().Selected
	}
	decision.out = s.nodes[id]
	return decision
}
func (s *snapshot) known(id string) bool {
	_, g := s.selected[id]
	return g || s.nodes[id] != nil || id == "block"
}

func (s *snapshot) dataDialer(r *resource) transport.DialFunc {
	if w := r.Spec.WireGuard; w != nil && s.resolver != nil {
		return s.resolver.ViaTunnel(r.Spec.ID, r.Dial, w.Family == "dual")
	}
	return r.Dial
}

// Reserve capacity for lazy tunnel stacks and pooled clients even before
// the first packet. A shared resource is counted once across publication.
func outboundBudget(n config.Node) int64 {
	if n.Disabled {
		return 0
	}
	switch n.Type {
	case "wireguard":
		return 8 << 20
	case "awg":
		return 16 << 20
	case "hysteria2", "tuic":
		return 256 << 10
	case "anytls":
		return 128 << 10
	}
	return 0
}

type peerID struct{ local, remote string }

func peer(n config.Node) peerID {
	if w := n.WireGuard; w != nil && !n.Disabled {
		return peerID{w.PrivateKey, w.PublicKey}
	}
	return peerID{}
}

func prepare(c *config.Config, prev *snapshot, dial transport.DialFunc) (*snapshot, Plan, error) {
	return prepareRetained(c, prev, dial, nil)
}
func prepareRetained(c *config.Config, prev *snapshot, dial transport.DialFunc, retained map[*resource]bool) (*snapshot, Plan, error) {
	plan := Plan{}
	s := &snapshot{cfg: c, checkFlows: len(c.Revoke) != 0, nodes: map[string]*resource{}, selected: map[string]*choice{}, sets: map[[32]byte]*matcher{}, generation: 1}
	if prev != nil {
		s.generation = prev.generation + 1
		plan.Peak = prev.footprint
	}
	for r := range retained {
		plan.Peak += 8192 + outboundBudget(r.Spec)
	}
	ok := false
	defer func() {
		if !ok {
			s.release()
		}
	}()
	change := func(path string) { plan.Changes = append(plan.Changes, path) }
	invalid := func(path, reason string) (*snapshot, Plan, error) { return nil, plan, config.Invalid(path, reason) }
	if prev == nil {
		change("start")
	} else {
		a := prev.cfg
		if c.Listen != a.Listen {
			plan.Restart = append(plan.Restart, "listen")
		}
		if c.Mode != a.Mode {
			plan.Restart = append(plan.Restart, "mode")
		}
		if !reflect.DeepEqual(c.Tun, a.Tun) {
			if c.Tun == nil || a.Tun == nil {
				plan.Restart = append(plan.Restart, "tun")
			} else {
				x, y := reflect.ValueOf(*a.Tun), reflect.ValueOf(*c.Tun)
				for i := 0; i < x.NumField(); i++ {
					if !reflect.DeepEqual(x.Field(i).Interface(), y.Field(i).Interface()) {
						plan.Restart = append(plan.Restart, "tun."+strings.Split(x.Type().Field(i).Tag.Get("json"), ",")[0])
					}
				}
			}
		}
		if c.LogLevel != a.LogLevel {
			change("logLevel")
		}
		if c.Limits != a.Limits {
			change("limits")
		}
		if !reflect.DeepEqual(c.Groups, a.Groups) {
			change("groups")
		}
		if c.Final != a.Final {
			change("final")
		}
		if !reflect.DeepEqual(c.Revoke, a.Revoke) {
			change("revoke")
		}
	}
	// Bound both allocation churn and retained structures before building indexes.
	var entries int64
	maximum := int64(c.Limits.MemoryMiB) << 20
	if available := budget.Available(); available < maximum {
		maximum = min(maximum, plan.Peak+available)
	}
	reserve := func(bytes int64) bool { return bytes+plan.Peak <= maximum }
	s.footprint = 1<<20 + int64(len(c.Nodes))*8192 + int64(len(c.Rules))*512
	plan.Peak += s.footprint
	if !reserve(0) {
		return nil, plan, config.Fail("resource_limit", "$.limits.memoryMiB", "snapshot exceeds budget")
	}
	s.dnsContext, s.stopDNS = context.WithCancel(context.Background())
	direct := dial
	dnsChanged := prev != nil && !reflect.DeepEqual(c.DNS, prev.cfg.DNS)
	if dnsChanged {
		a, b := prev.cfg.DNS, c.DNS
		if a == nil {
			a = &config.DNS{}
		}
		if b == nil {
			b = &config.DNS{}
		}
		if a.Listen != b.Listen {
			plan.Restart = append(plan.Restart, "dns.listen")
		}
		if a.FakePath != b.FakePath {
			plan.Restart = append(plan.Restart, "dns.fakePath")
		}
		change("dns")
	}
	if c.DNS != nil {
		s.resolver = resolver.New(*c.DNS, dial)
		direct = s.resolver.Direct()
		dial = s.resolver.Endpoint()
	}
	s.nodes["direct"] = resourceOf(transport.Direct(direct))
	peers := map[peerID]bool{}
	oldPeers := map[peerID]bool{}
	for r := range retained {
		oldPeers[peer(r.Spec)] = true
	}
	if prev != nil {
		for _, n := range prev.cfg.Nodes {
			oldPeers[peer(n)] = true
		}
	}
	for i, n := range c.Nodes {
		s.checkFlows = s.checkFlows || n.Disabled
		path := fmt.Sprintf("$.nodes[%d]", i)
		if !config.ID(n.ID) || s.known(n.ID) {
			return invalid(path+".id", "duplicate or reserved ID")
		}
		if ap, err := netip.ParseAddrPort(c.Listen); err == nil && n.Server == ap.Addr().String() && n.Port == ap.Port() {
			return invalid(path+".server", "proxy loop")
		}
		if c.DNS != nil && len(c.DNS.Bootstrap) == 0 {
			if _, err := netip.ParseAddr(n.Server); err != nil {
				return invalid(path+".server", "explicit bootstrap required")
			}
		}
		extra := outboundBudget(n)
		s.footprint += extra
		key := peer(n)
		if key != (peerID{}) {
			if peers[key] {
				return invalid(path+".wireguard", "duplicate live peer identity")
			}
			peers[key] = true
		}
		_, serverErr := netip.ParseAddr(n.Server)
		canReuse := !dnsChanged || serverErr == nil
		if !canReuse && prev.cfg.DNS != nil && c.DNS != nil {
			canReuse = prev.cfg.DNS.IPv6 == c.DNS.IPv6 && reflect.DeepEqual(prev.cfg.DNS.Bootstrap, c.DNS.Bootstrap)
		}
		if prev != nil && canReuse && prev.nodes[n.ID] != nil && reflect.DeepEqual(n, prev.nodes[n.ID].Spec) {
			r := prev.nodes[n.ID]
			r.refs.Add(1)
			s.nodes[n.ID] = r
			continue
		}
		if key != (peerID{}) && oldPeers[key] {
			// Concurrent sockets with one static identity cause the remote peer
			// to roam between ports. Require explicit replacement as one unit.
			plan.Restart = append(plan.Restart, "nodes."+n.ID+".wireguard")
		}
		if !reserve(extra) {
			return nil, plan, config.Fail("resource_limit", path, "outbound pool or tunnel exceeds memory budget")
		}
		plan.Peak += extra
		out, err := transport.New(n, path, dial)
		if err != nil {
			return nil, plan, err
		}
		s.nodes[n.ID] = resourceOf(out)
		change("nodes." + n.ID)
	}
	if prev != nil {
		for _, n := range prev.cfg.Nodes {
			if s.nodes[n.ID] == nil {
				change("nodes." + n.ID)
			}
		}
	}
	seen := map[string]bool{}
	for i, id := range c.Revoke {
		if seen[id] || !config.ID(id) || id == "direct" || id == "block" {
			return invalid(fmt.Sprintf("$.revoke[%d]", i), "invalid revocation")
		}
		if n := s.nodes[id]; n != nil && !n.Spec.Disabled {
			return invalid(fmt.Sprintf("$.revoke[%d]", i), "revoked node must be removed or disabled")
		}
		seen[id] = true
	}
	for i, g := range c.Groups {
		path := fmt.Sprintf("$.groups[%d]", i)
		if !config.ID(g.ID) || s.known(g.ID) {
			return invalid(path+".id", "duplicate or reserved ID")
		}
		if !slices.Contains(g.Members, g.Selected) {
			return invalid(path+".selected", "selection is absent")
		}
		members := map[string]bool{}
		for j, id := range g.Members {
			// Groups are intentionally flat. Reject nesting, cycles and implicit direct fallback.
			if members[id] || s.nodes[id] == nil || s.nodes[id].Spec.Disabled || id == "direct" {
				return invalid(fmt.Sprintf("%s.members[%d]", path, j), "unique enabled node required")
			}
			members[id] = true
		}
		if prev != nil && !dnsChanged && prev.selected[g.ID] != nil {
			unchanged := true
			for _, id := range g.Members {
				if s.nodes[id] != prev.nodes[id] {
					unchanged = false
					break
				}
			}
			if unchanged && slices.ContainsFunc(prev.cfg.Groups, func(old config.Group) bool { return reflect.DeepEqual(old, g) }) {
				s.selected[g.ID] = prev.selected[g.ID]
				continue
			}
		}
		v, err := newChoice(g, path, prev)
		if err != nil {
			return nil, plan, err
		}
		s.selected[g.ID] = v
	}
	if !s.known(c.Final) {
		return invalid("$.final", "unknown target")
	}
	add := func(l config.List, path string) (*matcher, error) {
		count := int64(len(l.Domains) + len(l.Exact) + len(l.CIDRs) + len(l.Keywords) + len(l.Regex))
		entries += count
		if entries > 200000 {
			return nil, config.Fail("resource_limit", path, "too many list entries")
		}
		size := count * 96
		for _, part := range [][]string{l.Domains, l.Exact, l.CIDRs} {
			for _, v := range part {
				size += int64(len(v)) * 3
			}
		}
		key := l.IndexDigest
		if key == ([32]byte{}) {
			key = fingerprint(l)
		}
		if m := s.sets[key]; m != nil {
			return m, nil
		}
		s.footprint += size
		if prev != nil {
			if m := prev.sets[key]; m != nil {
				s.sets[key] = m
				if m.compact != nil {
					s.footprint += m.compact.Bytes
				}
				return m, nil
			}
		}
		working := size * 9
		if largeNames(l) {
			working = max(6<<20, size*3)
		}
		if !reserve(working) {
			return nil, config.Fail("resource_limit", path, "index construction exceeds budget")
		}
		plan.Peak += working
		m := buildMatcher(l)
		var err error
		if l.SRS != "" {
			m.compact, err = ruleset.Parse(path+".srs", l.SRS, maximum-plan.Peak)
		} else if len(l.Keywords)+len(l.Regex) > 0 {
			m.compact, err = ruleset.Patterns(path, l.Keywords, l.Regex)
		}
		if err != nil {
			return nil, err
		}
		if m.compact != nil {
			if !reserve(m.compact.Bytes) {
				return nil, config.Fail("resource_limit", path, "list exceeds memory budget")
			}
			s.footprint += m.compact.Bytes
			plan.Peak += m.compact.Bytes
		}
		s.sets[key] = m
		return m, nil
	}
	lists := map[string]*matcher{}
	for i := range c.Lists {
		l := &c.Lists[i]
		path := fmt.Sprintf("$.lists[%d]", i)
		if !config.ID(l.ID) || lists[l.ID] != nil {
			return invalid(path+".id", "duplicate or invalid ID")
		}
		if len(l.Domains)+len(l.Exact)+len(l.CIDRs)+len(l.Keywords)+len(l.Regex) == 0 && l.SRS == "" {
			return invalid(path, "empty list")
		}
		if l.IndexDigest == ([32]byte{}) {
			if err := normalizeList(l, path); err != nil {
				return nil, plan, err
			}
			l.IndexDigest = fingerprint(l)
		}
		m, err := add(*l, path)
		if err != nil {
			return nil, plan, err
		}
		if m.compact != nil {
			l.Prefixes = m.compact.Prefixes
			l.Selectors = m.compact.Selectors
		}
		lists[l.ID] = m
	}
	ids := map[string]bool{}
	for i := range c.Rules {
		r := &c.Rules[i]
		s.checkFlows = s.checkFlows || r.Immediate
		path := fmt.Sprintf("$.rules[%d]", i)
		if r.Process != "" {
			if c.Mode != "tun" || !owner.Available() {
				return nil, plan, config.Unsupported(path + ".process")
			}
			r.Process = owner.Normalize(r.Process)
			if r.Process == "" {
				return invalid(path+".process", "absolute Windows .exe path required")
			}
			s.apps = true
		}
		if !config.ID(r.ID) || ids[r.ID] {
			return invalid(path+".id", "duplicate or invalid ID")
		}
		ids[r.ID] = true
		if !s.known(r.Target) {
			return invalid(path+".target", "unknown target")
		}
		if r.Immediate && r.Target != "block" {
			return invalid(path+".immediate", "only allowed on block")
		}
		if r.Network != "" && r.Network != "tcp" && r.Network != "udp" {
			return invalid(path+".network", "expected tcp or udp")
		}
		if r.Private && r.Target != "direct" && c.Tun != nil && c.Tun.Selective {
			return nil, plan, config.Unsupported(path + ".private")
		}
		seenPorts := make(map[uint16]bool, len(r.Ports))
		for j, port := range r.Ports {
			if port == 0 || seenPorts[port] {
				return invalid(fmt.Sprintf("%s.ports[%d]", path, j), "invalid or duplicate port")
			}
			seenPorts[port] = true
		}
		cr := compiledRule{}
		if len(r.Domains)+len(r.Exact)+len(r.CIDRs) > 0 {
			l := config.List{Domains: r.Domains, Exact: r.Exact, CIDRs: r.CIDRs}
			if err := normalizeList(&l, path); err != nil {
				return nil, plan, err
			}
			r.Domains = l.Domains
			r.Exact = l.Exact
			r.CIDRs = l.CIDRs
			m, err := add(l, path)
			if err != nil {
				return nil, plan, err
			}
			cr.sets = append(cr.sets, m)
		}
		seenLists := make(map[string]bool)
		for j, id := range r.Lists {
			m := lists[id]
			if m == nil || seenLists[id] {
				return invalid(fmt.Sprintf("%s.lists[%d]", path, j), "unknown or duplicate list")
			}
			seenLists[id] = true
			cr.sets = append(cr.sets, m)
		}
		if len(cr.sets) == 0 && len(r.Ports) == 0 && !r.Private && r.Network == "" && r.Process == "" {
			return invalid(path, "empty condition, use final")
		}
		cr.rule = *r
		s.rules = append(s.rules, cr)
	}
	if prev != nil {
		if !reflect.DeepEqual(c.Lists, prev.cfg.Lists) {
			change("lists")
		}
		if !reflect.DeepEqual(c.Rules, prev.cfg.Rules) {
			change("rules")
		}
	}
	s.digest = digestOf(c)
	ok = true
	return s, plan, nil
}

func digestOf(c *config.Config) [32]byte {
	semantic := *c
	semantic.Revision, semantic.Base = "", ""
	// The immutable indexes already have a digest of the normalized list
	// (including ID). Do not marshal hundreds of thousands of domains again
	// on each unrelated save. Journal recovery recomputes missing digests.
	semantic.Lists = nil
	keys := make([][32]byte, len(c.Lists))
	for i, l := range c.Lists {
		keys[i] = l.IndexDigest
		if keys[i] == ([32]byte{}) {
			keys[i] = fingerprint(l)
		}
	}
	return fingerprint(struct {
		Settings config.Config
		Lists    [][32]byte
	}{semantic, keys})
}
