// SPDX-License-Identifier: GPL-3.0-or-later
// Package owner associates a local flow with its image. TCP needs both ends
// to avoid confusing reused ports. Ambiguous UDP bindings are not attributed.
package owner

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"

	"github.com/sagernet/sing/common/winiphlpapi"
	"golang.org/x/sys/windows"
)

type key struct{}
type flow struct {
	network  string
	src, dst netip.AddrPort
}

var load = sync.OnceValue(winiphlpapi.LoadExtendedTable)

func Available() bool { return load() == nil }
func Normalize(name string) string {
	if len(name) > 1024 || strings.ContainsAny(name, "\x00\r\n") || !filepath.IsAbs(name) || !strings.EqualFold(filepath.Ext(name), ".exe") {
		return ""
	}
	return filepath.Clean(name)
}

// Remember the original tuple before FakeIP and transparent redirection.
// Delay the syscall until the active snapshot actually has process rules.
func WithSocket(ctx context.Context, network string, src, dst netip.AddrPort) context.Context {
	return context.WithValue(ctx, key{}, flow{network, unmap(src), unmap(dst)})
}
func unmap(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap().WithZone(""), a.Port())
}
func endpoint(ip netip.Addr, port uint32) netip.AddrPort {
	return netip.AddrPortFrom(ip.Unmap(), winiphlpapi.DwordToPort(port))
}

func From(ctx context.Context) string {
	f, ok := ctx.Value(key{}).(flow)
	if !ok || !f.src.IsValid() || f.src.Port() == 0 || ctx.Err() != nil || !Available() {
		return ""
	}
	pid := f.process()
	if pid == 0 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var path [1025]uint16
	size := uint32(len(path))
	if windows.QueryFullProcessImageName(h, 0, &path[0], &size) != nil {
		return ""
	}
	return Normalize(windows.UTF16ToString(path[:size]))
}
func (f flow) process() uint32 {
	var pid uint32
	var matched, ambiguous bool
	accept := func(src, dst netip.AddrPort, id uint32) {
		if src.Port() != f.src.Port() || src != f.src && (f.network != "udp" || !src.Addr().IsUnspecified()) {
			return
		}
		if f.network == "tcp" && dst != f.dst {
			return
		}
		if matched && id != pid {
			ambiguous = true
		}
		pid, matched = id, true
	}
	switch {
	case f.network == "tcp" && f.src.Addr().Is4():
		rows, err := winiphlpapi.GetExtendedTcpTable()
		if err != nil {
			return 0
		}
		for _, r := range rows {
			accept(endpoint(winiphlpapi.DwordToAddr(r.DwLocalAddr), r.DwLocalPort),
				endpoint(winiphlpapi.DwordToAddr(r.DwRemoteAddr), r.DwRemotePort), r.DwOwningPid)
		}
	case f.network == "tcp":
		rows, err := winiphlpapi.GetExtendedTcp6Table()
		if err != nil {
			return 0
		}
		for _, r := range rows {
			accept(endpoint(netip.AddrFrom16(r.UcLocalAddr), r.DwLocalPort),
				endpoint(netip.AddrFrom16(r.UcRemoteAddr), r.DwRemotePort), r.DwOwningPid)
		}
	case f.network == "udp" && f.src.Addr().Is4():
		rows, err := winiphlpapi.GetExtendedUdpTable()
		if err != nil {
			return 0
		}
		for _, r := range rows {
			accept(endpoint(winiphlpapi.DwordToAddr(r.DwLocalAddr), r.DwLocalPort), netip.AddrPort{}, r.DwOwningPid)
		}
	case f.network == "udp":
		rows, err := winiphlpapi.GetExtendedUdp6Table()
		if err != nil {
			return 0
		}
		for _, r := range rows {
			accept(endpoint(netip.AddrFrom16(r.UcLocalAddr), r.DwLocalPort), netip.AddrPort{}, r.DwOwningPid)
		}
	}
	if ambiguous {
		return 0
	}
	return pid
}
