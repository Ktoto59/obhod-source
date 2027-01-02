// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"golang.org/x/sys/unix"
)

const table = "obhod_native"

type addressSets struct {
	IPv4, IPv6, Transport []string
	Scoped                [2][]string
	scopedBytes           int
	err                   error
}

func (a *addressSets) addSelector(f config.IPSelector) {
	// Bound expansion when many subrules reference a long parent port
	// list. Reject before staging either the new rules or their barrier.
	if a.err != nil {
		return
	}
	a.scopedBytes += 128 + len(f.Ports)*26 + len(f.Prefixes)*48
	if a.scopedBytes > config.MaxDocument {
		a.err = config.Fail("resource_limit", "$.rules", "scoped firewall rules exceed budget")
		return
	}
	protocol := "{ tcp, udp }"
	if f.Network == "tcp" || f.Network == "udp" {
		protocol = f.Network
	}
	ports := ""
	if len(f.Ports) != 0 {
		values := make([]string, len(f.Ports))
		for i, pair := range f.Ports {
			values[i] = strconv.Itoa(int(pair[0]))
			if pair[0] != pair[1] {
				values[i] += "-" + strconv.Itoa(int(pair[1]))
			}
		}
		ports = " th dport { " + strings.Join(values, ", ") + " }"
	}
	var groups [2][]string
	for _, p := range f.Prefixes {
		i := 0
		if p.Addr().Is6() {
			i = 1
		}
		groups[i] = append(groups[i], p.String())
	}
	for i, prefixes := range groups {
		if len(prefixes) > 0 {
			family := []string{"ip", "ip6"}[i]
			a.Scoped[i] = append(a.Scoped[i], family+" daddr { "+strings.Join(prefixes, ", ")+" } meta l4proto "+protocol+ports)
		}
	}
}

func addresses(c *config.Config) addressSets {
	// Old FakeIPs can outlive a configuration change. Keep IPv6 selections
	// even in IPv4-only mode, where they must be dropped before the WAN.
	result := addressSets{IPv4: []string{"198.18.0.0/15"}, IPv6: []string{"2001:2::/48"}}
	refs := map[string][]*config.Rule{}
	for i := range c.Rules {
		r := &c.Rules[i]
		if r.Target == "direct" {
			continue
		}
		if len(r.CIDRs) > 0 {
			var parent coverage
			parent.add(r)
			parent.normalize()
			result.prefixes(&parent, r.CIDRs)
		}
		if len(r.Domains)+len(r.Exact)+len(r.CIDRs)+len(r.Lists) == 0 && !r.Private {
			condition := "meta l4proto { tcp, udp }"
			if r.Network == "udp" || r.Network == "tcp" {
				condition = "meta l4proto " + r.Network
			}
			if len(r.Ports) > 0 {
				ports := make([]string, len(r.Ports))
				for i, port := range r.Ports {
					ports[i] = strconv.Itoa(int(port))
				}
				condition += " th dport { " + strings.Join(ports, ", ") + " }"
			}
			result.Transport = append(result.Transport, condition)
		}
		for _, id := range r.Lists {
			refs[id] = append(refs[id], r)
		}
	}
	for _, l := range c.Lists {
		if len(refs[l.ID]) == 0 || len(l.CIDRs)+len(l.Prefixes)+len(l.Selectors) == 0 {
			continue
		}
		var parent coverage
		for _, r := range refs[l.ID] {
			parent.add(r)
		}
		parent.normalize()
		result.prefixes(&parent, l.CIDRs)
		result.prefixes(&parent, l.Prefixes)
		for _, f := range l.Selectors {
			result.scoped(&parent, f)
		}
	}
	for i := range result.Scoped {
		slices.Sort(result.Scoped[i])
		result.Scoped[i] = slices.Compact(result.Scoped[i])
	}
	slices.Sort(result.IPv4)
	slices.Sort(result.IPv6)
	result.IPv4 = slices.Compact(result.IPv4)
	result.IPv6 = slices.Compact(result.IPv6)
	slices.Sort(result.Transport)
	result.Transport = slices.Compact(result.Transport)
	return result
}
func nft(input string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.Stdin = strings.NewReader(input)
	b, err := cmd.Output()
	if err != nil {
		return "", config.Fail("firewall_failed", "$.tun.selective", "nft transaction failed")
	}
	return string(b), nil
}

func (p *policyState) marker() string { return "owner_" + strings.ReplaceAll(p.Owner, "-", "") }
func (p *policyState) ownedTable() (bool, error) {
	all, err := nft("", "list", "tables")
	if err != nil {
		return false, err
	}
	if !slices.Contains(strings.Split(all, "\n"), "table inet "+table) {
		return false, nil
	}
	spec, err := nft("", "-t", "list", "table", "inet", table)
	if err != nil || !strings.Contains(spec, "chain "+p.marker()+" {") {
		return false, config.Fail("firewall_busy", "$.tun.selective", "foreign table present")
	}
	return true, nil
}

// Both supported OpenWrt releases hold this flock across fw4's nft batch.
// A handle may be reused when a chain is rebuilt. Keep the lock from the
// first listing through the commit, including when removing owned hooks.
func lockFW4(path string, timeout time.Duration) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, config.Fail("firewall_failed", "$.tun.selective", "cannot open fw4 lock")
	}
	deadline := time.Now().Add(timeout)
	if s, err := f.Stat(); err == nil && s.Mode().IsRegular() {
		for {
			err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
			if err == nil {
				return f, nil
			}
			if !errors.Is(err, unix.EWOULDBLOCK) || !time.Now().Before(deadline) {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	f.Close()
	return nil, config.Fail("firewall_failed", "$.tun.selective", "cannot acquire fw4 lock")
}

func openWrtLock() (*os.File, error) {
	if _, err := os.Stat("/sbin/fw4"); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return lockFW4("/var/run/fw4.lock", 3*time.Second)
}

func (p *policyState) fw4(b *bytes.Buffer, add, required bool) error {
	all, err := nft("", "list", "tables")
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Split(all, "\n"), "table inet fw4") {
		// fw4 restart releases its lock between stop and start. Acknowledge
		// refresh only after a new forward chain has actually been hooked.
		if required {
			return config.Fail("firewall_failed", "$.tun.selective", "fw4 is not ready")
		}
		return nil
	}
	for _, chain := range []string{"input", "forward"} {
		current, err := nft("", "-a", "list", "chain", "inet", "fw4", chain)
		if err != nil {
			return err
		}
		for _, rule := range strings.Split(current, "\n") {
			if !strings.Contains(rule, "comment \""+p.marker()+"\"") {
				continue
			}
			_, handle, ok := strings.Cut(rule, "# handle ")
			id, err := strconv.ParseUint(strings.TrimSpace(handle), 10, 64)
			if !ok || err != nil {
				return config.Fail("firewall_failed", "$.tun.selective", "cannot identify owned hook")
			}
			fmt.Fprintf(b, "delete rule inet fw4 %s handle %d\n", chain, id)
		}
	}
	if add {
		p.writeHooks(b)
	}
	return nil
}

func (p *policyState) writeHooks(b *bytes.Buffer) {
	for _, chain := range []string{"input", "forward"} {
		fmt.Fprintf(b, "insert rule inet fw4 %s meta iif %d iifname %q counter accept comment %q\n", chain, p.tunIndex, p.Tun.Name, p.marker())
	}
	fmt.Fprintf(b, "insert rule inet fw4 forward meta oif %d oifname %q meta mark %d counter accept comment %q\n", p.tunIndex, p.Tun.Name, selectMark, p.marker())
}

// Called under fw4.lock for changes to its chains. A live configuration
// update only replaces our own table, without touching the reload file.
func (p *policyState) commitFilter(b *bytes.Buffer, syncHooks, add bool) error {
	apply := func() error {
		if b.Len() == 0 {
			return nil
		}
		_, err := nft(b.String(), "-f", "-")
		return err
	}
	if syncHooks && p.path == "/var/run/obhod/network-obhod-tun.json" {
		return p.withReloadFile("/var/run/obhod/fw4-native.nft", add, apply)
	}
	return apply()
}

func (p *policyState) removeFilter() error {
	lock, err := openWrtLock()
	if err != nil {
		return err
	}
	if lock != nil {
		defer lock.Close()
	}
	owned, err := p.ownedTable()
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if owned {
		fmt.Fprintln(&b, "delete table inet", table)
	}
	if err = p.fw4(&b, false, false); err != nil {
		return err
	}
	return p.commitFilter(&b, lock != nil, false)
}

// All filtering happens in the kernel before marking packets for the separate
// route table. No NFQUEUE or listener on a LAN address is required.
func (p *policyState) filter(desired addressSets, barrier *addressSets, owned bool) string {
	var b bytes.Buffer
	if owned {
		fmt.Fprintln(&b, "delete table inet", table)
	}
	fmt.Fprintln(&b, "table inet", table, "{")
	fmt.Fprintln(&b, "chain", p.marker(), "{ }")
	sets := func(name string, values addressSets) {
		for i, list := range [][]string{values.IPv4, values.IPv6} {
			if len(list) == 0 {
				continue
			}
			family := []int{4, 6}[i]
			fmt.Fprintf(&b, "set %s%d { type ipv%d_addr; flags interval; auto-merge; elements = { %s }; }\n", name, family, family, strings.Join(list, ", "))
		}
	}
	sets("selected", desired)
	if barrier != nil {
		sets("pending", *barrier)
	}
	fmt.Fprintln(&b, "chain classify {")
	fmt.Fprintln(&b, "fib daddr type local return")
	ipv6 := slices.Contains(p.Tun.Routes, "::/0")
	if !ipv6 {
		fmt.Fprintf(&b, "meta nfproto ipv6 ct direction original ct mark %d counter drop\n", selectMark)
	}
	fmt.Fprintf(&b, "ct direction original ct mark %d meta mark set %d counter return\n", selectMark, selectMark)
	// A permitted LAN can query an external DNS IP or the local dnsmasq.
	// TUN receives all external UDP/TCP 53, even if the IP isn't selected.
	if !ipv6 {
		fmt.Fprintln(&b, "meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 counter drop")
	}
	fmt.Fprintf(&b, "meta l4proto { tcp, udp } th dport 53 meta mark set %d counter return\n", selectMark)
	fmt.Fprintln(&b, "ip daddr { 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 } return")
	fmt.Fprintln(&b, "ip6 daddr { ::1, fc00::/7, fe80::/10, ff00::/8 } return")
	for _, condition := range desired.Transport {
		if !ipv6 {
			fmt.Fprintf(&b, "meta nfproto ipv6 %s counter drop\n", condition)
		}
		fmt.Fprintf(&b, "%s jump steer\n", condition)
	}
	for i, f := range []string{"ip", "ip6"} {
		for _, condition := range desired.Scoped[i] {
			if i == 1 && !ipv6 {
				fmt.Fprintf(&b, "%s counter drop\n", condition)
			} else {
				fmt.Fprintf(&b, "%s jump steer\n", condition)
			}
		}
		if i == 1 && !ipv6 {
			fmt.Fprintln(&b, "ip6 daddr @selected6 counter drop")
			if barrier != nil {
				fmt.Fprintln(&b, "ip6 daddr @pending6 counter drop")
			}
			continue
		}
		suffix := []int{4, 6}[i]
		fmt.Fprintf(&b, "%s daddr @selected%d meta l4proto { tcp, udp } jump steer\n", f, suffix)
		// Unsupported protocols cannot be sent to the SOCKS/TCP/UDP path.
		// Never fall through to the ordinary WAN for a protected prefix.
		fmt.Fprintf(&b, "%s daddr @selected%d meta l4proto != { tcp, udp } counter drop\n", f, suffix)
		if barrier != nil {
			fmt.Fprintf(&b, "%s daddr @pending%d meta mark != %d counter drop\n", f, suffix, selectMark)
		}
	}
	if barrier != nil {
		for _, group := range barrier.Scoped {
			for _, condition := range group {
				fmt.Fprintf(&b, "%s meta mark != %d counter drop\n", condition, selectMark)
			}
		}
		for _, condition := range barrier.Transport {
			fmt.Fprintf(&b, "%s meta mark != %d counter drop\n", condition, selectMark)
		}
	}
	fmt.Fprintln(&b, "}")
	fmt.Fprintln(&b, "chain steer {")
	fmt.Fprintf(&b, "ct mark 0 ct mark set %d\n", selectMark)
	fmt.Fprintf(&b, "meta mark set %d counter\n", selectMark)
	fmt.Fprintln(&b, "}")
	fmt.Fprintln(&b, "chain lan { type filter hook prerouting priority -149; policy accept;")
	fmt.Fprintf(&b, "iifname { \"%s\" } jump classify\n", strings.Join(p.Tun.Interfaces, "\", \""))
	fmt.Fprintln(&b, "}")
	fmt.Fprintln(&b, "chain router { type route hook output priority -149; policy accept;")
	fmt.Fprintf(&b, "meta mark != %d jump classify\n", bypassMark)
	fmt.Fprintln(&b, "}\n}")
	return b.String()
}
func (p *policyState) install(desired addressSets, barrier *addressSets, refresh bool) error {
	var lock *os.File
	if refresh {
		var err error
		lock, err = openWrtLock()
		if err != nil {
			return err
		}
		if lock != nil {
			defer lock.Close()
		}
	}
	owned, err := p.ownedTable()
	if err != nil {
		return err
	}
	var b bytes.Buffer
	b.WriteString(p.filter(desired, barrier, owned))
	if refresh {
		if err := p.fw4(&b, true, lock != nil); err != nil {
			return err
		}
	}
	return p.commitFilter(&b, lock != nil, true)
}
func (p *policyState) Reconcile(c *config.Config) error {
	return p.reconcile(c, 2500*time.Millisecond)
}

// During boot and procd respawn fw4 can be rebuilding all zones. Allow more
// than one 3 s lock attempt without extending the deadline for live updates.
func (p *policyState) installInitial(c *config.Config) error {
	return p.reconcile(c, 12*time.Second)
}

func (p *policyState) reconcile(c *config.Config, retryWindow time.Duration) error {
	desired := addresses(c)
	if desired.err != nil {
		return desired.err
	}
	limit := time.Now().Add(retryWindow)
	for {
		err := p.install(desired, nil, true)
		var issue *config.Problem
		if !errors.As(err, &issue) || issue.Code != "firewall_failed" || !time.Now().Before(limit) {
			return err
		}
		// Re-read ownership and all handles on every attempt. A stale batch
		// is never resubmitted, and a foreign table never triggers a retry.
		time.Sleep(250 * time.Millisecond)
	}
}
func (p *policyState) Stage(before, after *config.Config) (func() error, func() error, error) {
	current, next := addresses(before), addresses(after)
	if current.err != nil {
		return nil, nil, current.err
	}
	if next.err != nil {
		return nil, nil, next.err
	}
	if slices.Equal(current.IPv4, next.IPv4) && slices.Equal(current.IPv6, next.IPv6) && slices.Equal(current.Transport, next.Transport) &&
		slices.Equal(current.Scoped[0], next.Scoped[0]) && slices.Equal(current.Scoped[1], next.Scoped[1]) {
		return nil, nil, nil
	}
	// Preserve the old selection. Newly protected addresses are closed until
	// the new snapshot is published. Never let them escape into the main table.
	if err := p.install(current, &next, false); err != nil {
		return nil, nil, err
	}
	return func() error { return p.install(next, nil, false) }, func() error { return p.install(current, nil, false) }, nil
}
