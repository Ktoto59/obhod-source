// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"encoding/json"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/netlink"
	"github.com/sagernet/sing/common/control"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"path/filepath"
	"reflect"
)

const bypassMark = 0x4f4248
const selectMark = 0x4f4249
const routeProtocol = 253
const safetyMetric = 42761

type policyState struct {
	Owner                   string     `json:"owner"`
	Namespace               string     `json:"namespace"`
	Tun                     config.Tun `json:"tun"`
	path                    string
	inherited               bool
	ready                   bool
	tunIndex                int // Valid for this TUN only. Never recover it from disk.
	rules                   []*netlink.Rule
	guards                  []*netlink.Route
	addedRules, addedGuards int
}

func (d *Driver) platform(t *config.Tun) error {
	d.options.EXP_ExternalConfiguration = true
	d.dialer.Control = control.RoutingMark(bypassMark)
	busy := config.Fail("route_busy", "$.tun.table", "route ownership or recovery conflict")
	if d.Runtime == "" {
		return busy
	}
	for _, name := range t.Interfaces {
		if _, err := net.InterfaceByName(name); err != nil {
			return config.Invalid("$.tun.interfaces", "interface does not exist")
		}
	}
	namespace, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return busy
	}
	p := &policyState{path: filepath.Join(d.Runtime, "network-"+t.Name+".json")}
	if data, err := os.ReadFile(p.path); err == nil {
		if json.Unmarshal(data, p) != nil || namespace != p.Namespace || !reflect.DeepEqual(*t, p.Tun) {
			return busy
		}
		id, err := uuid.FromString(p.Owner)
		if err != nil || id.String() != p.Owner {
			return busy
		}
		p.inherited = true
	} else if !os.IsNotExist(err) {
		return busy
	} else {
		id, err := uuid.NewV4()
		if err != nil {
			return busy
		}
		p.Owner = id.String()
		p.Namespace = namespace
		p.Tun = *t
	}
	p.desired()
	if err := p.check(); err != nil {
		return err
	}
	if !p.inherited {
		data, _ := json.Marshal(p)
		file, err := os.OpenFile(p.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return busy
		}
		_, err = file.Write(data)
		if err == nil {
			err = file.Sync()
		}
		file.Close()
		if err != nil {
			os.Remove(p.path)
			return busy
		}
	}
	d.policy = p
	d.cleanup = append(d.cleanup, func() {
		if p.ready || !p.inherited {
			p.clear()
		}
	})
	return nil
}

func (p *policyState) desired() {
	t := p.Tun
	seen := map[int]bool{}
	for _, s := range t.Routes {
		ip, prefix, _ := net.ParseCIDR(s)
		family := unix.AF_INET6
		if ip.To4() != nil {
			family = unix.AF_INET
		}
		// This route survives removal of the TUN on SIGKILL. A policy lookup
		// must never continue into main while the service is recovering.
		p.guards = append(p.guards, &netlink.Route{Table: t.Table, Family: family, Protocol: routeProtocol, Dst: prefix, Type: unix.RTN_BLACKHOLE, Priority: safetyMetric})
		if seen[family] {
			continue
		}
		seen[family] = true
		inputs := t.Interfaces
		if len(inputs) == 0 || t.Selective {
			inputs = []string{""}
		}
		for _, name := range inputs {
			r := netlink.NewRule()
			r.Family = family
			r.Table = t.Table
			r.Priority = t.Priority
			if t.Selective {
				r.Mark = selectMark
				r.MarkSet = true
			} else if name == "" {
				r.Mark = bypassMark
				r.MarkSet = true
				r.Invert = true
			} else {
				r.IifName = name
			}
			p.rules = append(p.rules, r)
		}
	}
}
func sameGuard(a, b *netlink.Route) bool {
	if a.Table != b.Table || a.Priority != b.Priority || a.Protocol != b.Protocol || a.Type != b.Type || a.Family != b.Family {
		return false
	}
	if a.Dst == nil {
		bits, _ := b.Dst.Mask.Size()
		return bits == 0
	}
	return a.Dst.String() == b.Dst.String()
}
func samePolicy(a, b *netlink.Rule) bool {
	if b.MarkSet && uint32(a.Mask) != ^uint32(0) || !b.MarkSet && a.Mask != -1 && a.Mask != 0 {
		return false
	}
	return a.Priority == b.Priority && a.Family == b.Family && a.Table == b.Table &&
		a.Mark == b.Mark && a.Invert == b.Invert && a.IifName == b.IifName && a.OifName == "" &&
		!a.Src.IsValid() && !a.Dst.IsValid() && a.UIDRange == nil && a.Dport == nil && a.Sport == nil &&
		a.IPProto == 0 && a.Tos == 0 && a.TunID == 0 && a.Flow == -1 && a.Goto == -1 &&
		a.SuppressPrefixlen == -1 && a.SuppressIfgroup == -1
}
func (p *policyState) check() error {
	fail := config.Fail("route_busy", "$.tun.table", "foreign route or policy present")
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: p.Tun.Table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return config.Fail("route_failed", "$.tun.table", "cannot enumerate routes, check NETLINK_ROUTE support")
	}
	for i := range routes {
		owned := false
		if p.inherited {
			for _, r := range p.guards {
				if sameGuard(&routes[i], r) {
					owned = true
					break
				}
			}
		}
		if !owned {
			return fail
		}
	}
	rules, err := netlink.RuleList(netlink.FAMILY_ALL)
	if err != nil {
		return config.Fail("route_failed", "$.tun.priority", "cannot enumerate policy rules, check NETLINK_ROUTE support")
	}
	claimed := make(map[*netlink.Rule]bool)
	for i := range rules {
		actual := &rules[i]
		if actual.Table != p.Tun.Table && actual.Priority != p.Tun.Priority {
			continue
		}
		owned := false
		if p.inherited {
			for _, r := range p.rules {
				if !claimed[r] && samePolicy(actual, r) {
					claimed[r] = true
					owned = true
					break
				}
			}
		}
		if !owned {
			return fail
		}
	}
	if len(claimed) != 0 && p.checkProtocols() != nil {
		return fail
	}
	if p.Tun.Selective {
		_, err = p.ownedTable()
		return err
	}
	return nil
}
func (p *policyState) clear() {
	rules, guards := p.rules, p.guards
	if !p.inherited {
		// A conflicting add can fail between check and installation. Never
		// delete the desired suffix that this process did not install.
		rules, guards = rules[:p.addedRules], guards[:p.addedGuards]
	}
	if p.Tun.Selective && p.removeFilter() != nil {
		return
	}
	failed := false
	for _, r := range rules {
		if err := changePolicy(r, false); err != nil && err != unix.ENOENT && err != unix.ESRCH {
			failed = true
		}
	}
	if failed {
		return
	}
	for _, r := range guards {
		if err := netlink.RouteDel(r); err != nil && err != unix.ENOENT && err != unix.ESRCH {
			failed = true
		}
	}
	if !failed {
		os.Remove(p.path)
	}
}

// CleanupRouter is only called under the IPC owner lock, after procd has
// stopped the instance. A foreign rule, TUN or namespace is never removed.
func CleanupRouter(runtime string) error {
	fail := config.Fail("recovery_failed", "$.tun", "network ownership conflict, check router before retry")
	p := &policyState{path: filepath.Join(runtime, "network-obhod-tun.json"), inherited: true}
	raw, err := config.ReadFile(p.path, 64<<10)
	if err != nil {
		if _, statErr := os.Lstat(p.path); os.IsNotExist(statErr) {
			return nil
		}
		return fail
	}
	namespace, err := os.Readlink("/proc/self/ns/net")
	if err != nil || json.Unmarshal(raw, p) != nil || p.Namespace != namespace || p.Tun.Name != "obhod-tun" || !p.Tun.Selective || config.ValidateTun(&p.Tun) != nil {
		return fail
	}
	if id, err := uuid.FromString(p.Owner); err != nil || id.String() != p.Owner {
		return fail
	}
	if _, err = net.InterfaceByName(p.Tun.Name); err == nil {
		return fail
	}
	p.desired()
	if err = p.check(); err != nil {
		return err
	}
	p.clear()
	if _, err = os.Lstat(p.path); !os.IsNotExist(err) {
		return fail
	}
	return nil
}
func (d *Driver) addresses(t *config.Tun) error {
	fail := config.Fail("tun_failed", "$.tun.addresses", "cannot configure TUN addresses")
	dev, err := netlink.LinkByName(t.Name)
	if err != nil {
		return fail
	}
	for _, s := range t.Addresses {
		a, err := netlink.ParseAddr(s)
		if err != nil {
			return fail
		}
		// System's TCP stack sends return packets to the adjacent virtual
		// gateway. Keep only the kernel's connected route for this link.
		if a.IP.To4() == nil {
			a.Flags |= unix.IFA_F_NODAD
		}
		if netlink.AddrAdd(dev, a) != nil {
			return fail
		}
	}
	// Device lifetime scopes this setting. No global sysctl changes.
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/"+t.Name+"/rp_filter", []byte("2"), 0644)
	return nil
}

func (d *Driver) routes(t *config.Tun) error {
	fail := config.Fail("route_failed", "$.tun.routes", "cannot create dedicated routing policy")
	dev, err := net.InterfaceByName(t.Name)
	if err != nil {
		return fail
	}
	p := d.policy
	p.tunIndex = dev.Index
	for _, r := range p.guards {
		if err := netlink.RouteAdd(r); err != nil && (!p.inherited || err != unix.EEXIST) {
			return fail
		}
		p.addedGuards++
		active := &netlink.Route{Table: t.Table, Family: r.Family, Protocol: routeProtocol, LinkIndex: dev.Index, Scope: netlink.SCOPE_LINK, Dst: r.Dst, Priority: 10}
		if netlink.RouteAdd(active) != nil {
			return fail
		}
		// The kernel removes the link-scoped route with the nonpersistent
		// TUN. Deleting it by a stale ifindex could affect another device.
	}
	existing, err := netlink.RuleList(netlink.FAMILY_ALL)
	if err != nil {
		return fail
	}
	for _, rule := range p.rules {
		found := false
		if p.inherited {
			for i := range existing {
				if samePolicy(&existing[i], rule) {
					found = true
					break
				}
			}
		}
		if !found && changePolicy(rule, true) != nil {
			return fail
		}
		p.addedRules++
	}
	if p.checkProtocols() != nil {
		return fail
	}
	if t.Selective {
		if err := d.installSelective(p); err != nil {
			return err
		}
	}
	p.ready = true
	return nil
}
