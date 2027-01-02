//go:build native_vm && linux && (amd64 || arm64 || mipsle)

// SPDX-License-Identifier: Apache-2.0
// Read the kernel table numbers directly in a disposable guest. BusyBox ip in
// the test images accepts only a narrow range in "route show table NUMBER".
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"syscall"

	"github.com/sagernet/netlink/nl"
	"golang.org/x/sys/unix"
)

type entry struct {
	Family   uint8  `json:"family"`
	Table    uint32 `json:"table"`
	Owner    uint8  `json:"owner"`
	Type     uint8  `json:"type"`
	Prefix   uint8  `json:"prefix"`
	Priority uint32 `json:"priority"`
	Mark     uint32 `json:"mark,omitempty"`
	Device   uint32 `json:"device,omitempty"`
}

func dump(request int, family int) ([]entry, error) {
	raw, err := syscall.NetlinkRIB(request, family)
	if err != nil {
		return nil, err
	}
	records, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return nil, err
	}
	rows := []entry{}
	for _, msg := range records {
		if msg.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return nil, fmt.Errorf("interrupted dump")
		}
		if msg.Header.Type == unix.NLMSG_DONE {
			return rows, nil
		}
		rule := request == unix.RTM_GETRULE
		if (rule && msg.Header.Type != unix.RTM_NEWRULE) || (!rule && msg.Header.Type != unix.RTM_NEWROUTE) {
			return nil, fmt.Errorf("unexpected message type %d", msg.Header.Type)
		}
		// fib_rule_hdr and rtmsg have the same length and layout up to table.
		// For a rule the protocol, if present, comes only from FRA_PROTOCOL.
		var hdr unix.RtMsg
		if err := binary.Read(bytes.NewReader(msg.Data), binary.NativeEndian, &hdr); err != nil {
			return nil, err
		}
		r := entry{Family: hdr.Family, Table: uint32(hdr.Table), Prefix: hdr.Dst_len, Type: hdr.Type}
		if !rule {
			r.Owner = hdr.Protocol
		}
		attrs, err := nl.ParseRouteAttr(msg.Data[unix.SizeofRtMsg:])
		if err != nil {
			return nil, err
		}
		for _, a := range attrs {
			t := a.Attr.Type
			if rule && t == unix.FRA_PROTOCOL {
				if len(a.Value) != 1 {
					return nil, fmt.Errorf("bad rule protocol")
				}
				r.Owner = a.Value[0]
				continue
			}
			var field *uint32
			switch {
			case rule && t == unix.FRA_TABLE, !rule && t == unix.RTA_TABLE:
				field = &r.Table
			case rule && t == unix.FRA_PRIORITY, !rule && t == unix.RTA_PRIORITY:
				field = &r.Priority
			case rule && t == unix.FRA_FWMARK:
				field = &r.Mark
			case !rule && t == unix.RTA_OIF:
				field = &r.Device
			default:
				continue
			}
			if len(a.Value) != 4 {
				return nil, fmt.Errorf("short numeric attribute %d", t)
			}
			*field = binary.NativeEndian.Uint32(a.Value)
		}
		if r.Table > 255 {
			rows = append(rows, r)
		}
	}
	return nil, fmt.Errorf("missing end of dump")
}

func main() {
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil || !bytes.Contains(cmdline, []byte(" obhod_lab=disposable")) {
		panic("disposable guest required")
	}
	records := map[string][]entry{"rules": {}, "routes": {}}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		for k, req := range map[string]int{"rules": unix.RTM_GETRULE, "routes": unix.RTM_GETROUTE} {
			rows, err := dump(req, family)
			if err != nil {
				panic(err)
			}
			records[k] = append(records[k], rows...)
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(records); err != nil {
		panic(err)
	}
}
