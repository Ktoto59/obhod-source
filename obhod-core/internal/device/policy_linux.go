// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"encoding/binary"
	"errors"

	"github.com/sagernet/netlink"
	"github.com/sagernet/netlink/nl"
	"golang.org/x/sys/unix"
)

// The pinned netlink.Rule API does not expose FRA_PROTOCOL. Tag both add
// and delete requests, including on MIPS where a full uint32 mask is -1
// when represented by an int. Only the two forms emitted by desired are used.
func changePolicy(r *netlink.Rule, add bool) error {
	kind, flags := unix.RTM_DELRULE, unix.NLM_F_ACK
	if add {
		kind, flags = unix.RTM_NEWRULE, flags|unix.NLM_F_CREATE|unix.NLM_F_EXCL
	}
	req := nl.NewNetlinkRequest(kind, flags)
	header := &nl.RtMsg{RtMsg: unix.RtMsg{Family: uint8(r.Family), Type: unix.FR_ACT_TO_TBL}}
	if r.Invert {
		header.Flags = netlink.FibRuleInvert
	}
	req.AddData(header)
	number := func(attr int, n uint32) {
		req.AddData(nl.NewRtAttr(attr, binary.NativeEndian.AppendUint32(nil, n)))
	}
	number(unix.FRA_PRIORITY, uint32(r.Priority))
	number(unix.FRA_TABLE, uint32(r.Table))
	if r.MarkSet {
		number(unix.FRA_FWMARK, r.Mark)
		number(unix.FRA_FWMASK, ^uint32(0))
	} else if r.IifName != "" {
		req.AddData(nl.NewRtAttr(unix.FRA_IIFNAME, []byte(r.IifName+"\x00")))
	} else {
		return errors.New("missing policy selector")
	}
	req.AddData(nl.NewRtAttr(unix.FRA_PROTOCOL, []byte{routeProtocol}))
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// Recovery may reuse a rule only if both its selectors and its protocol
// agree with the journal. RuleList alone omits the protocol.
func (p *policyState) checkProtocols() error {
	req := nl.NewNetlinkRequest(unix.RTM_GETRULE, unix.NLM_F_DUMP|unix.NLM_F_REQUEST)
	req.AddData(nl.NewIfInfomsg(unix.AF_UNSPEC))
	rows, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWRULE)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if len(row) < unix.SizeofRtMsg {
			return errors.New("short policy response")
		}
		attrs, err := nl.ParseRouteAttr(row[unix.SizeofRtMsg:])
		if err != nil {
			return err
		}
		var matches, tagged bool
		for _, attr := range attrs {
			switch attr.Attr.Type {
			case unix.FRA_TABLE:
				matches = len(attr.Value) >= 4 && binary.NativeEndian.Uint32(attr.Value) == uint32(p.Tun.Table)
			case unix.FRA_PROTOCOL:
				tagged = len(attr.Value) == 1 && attr.Value[0] == routeProtocol
			}
		}
		if matches && !tagged {
			return errors.New("unexpected policy owner")
		}
	}
	return nil
}
