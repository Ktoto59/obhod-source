//go:build with_wireguard && with_gvisor && with_awg

// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

const AWG = true

type awgBind struct{ *wireLink }

func (b *awgBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	port, err := b.open()
	return []conn.ReceiveFunc{b.recv}, port, err
}
func (b *awgBind) recv(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	n, err := b.read(bufs, sizes)
	if n != 0 {
		eps[0] = &conn.StdNetEndpoint{AddrPort: b.remote}
	}
	return n, err
}
func (b *awgBind) Send(bufs [][]byte, _ conn.Endpoint) error { return b.send(bufs, 0) }
func (b *awgBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if s != b.remote.String() {
		return nil, ErrDenied
	}
	return &conn.StdNetEndpoint{AddrPort: b.remote}, nil
}
func startAWG(nic *wireNIC, b *wireLink) wireDevice {
	t := &wireTun[tun.Event]{wireNIC: nic, events: make(chan tun.Event)}
	return device.NewDevice(t, &awgBind{b}, device.NewLogger(device.LogLevelSilent, ""))
}

func addAWG(c *config.AWG, path string, b *strings.Builder) error {
	if c == nil {
		return config.Invalid(path, "settings required")
	}
	if c.Jmin > c.Jmax {
		return config.Invalid(path+".jmin", "minimum exceeds maximum")
	}
	names := [...]string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4"}
	for i, n := range []int{c.Jc, c.Jmin, c.Jmax, c.S1, c.S2, c.S3, c.S4} {
		if n < 0 || n > 1500 {
			return config.Invalid(path+"."+names[i], "expected 0 to 1500")
		}
		fmt.Fprintf(b, "%s=%d\n", names[i], n)
	}
	var headers [4]device.UintRange
	for i, v := range []string{c.H1, c.H2, c.H3, c.H4} {
		field := fmt.Sprintf("%s.h%d", path, i+1)
		if v == "" {
			v = strconv.Itoa(i + 1)
		}
		if len(v) > 21 || headers[i].FromString(v) != nil {
			return config.Invalid(field, "invalid header range")
		}
		for _, prev := range headers[:i] {
			if prev.Overlap(headers[i]) {
				return config.Invalid(field, "overlapping header ranges")
			}
		}
		fmt.Fprintf(b, "h%d=%s\n", i+1, headers[i].ToString())
	}
	for i, v := range []string{c.I1, c.I2, c.I3, c.I4, c.I5} {
		if v == "" {
			continue
		}
		if !validSignature(v) {
			return config.Invalid(fmt.Sprintf("%s.i%d", path, i+1), "invalid or oversized AWG signature")
		}
		fmt.Fprintf(b, "i%d=%s\n", i+1, v)
	}
	return nil
}

// Bound the size before the device's UAPI parser. Never copy a line break,
// ignored trailing junk or an unchecked allocation length into a device command.
func validSignature(v string) bool {
	if len(v) > 2048 || strings.ContainsAny(v, "\x00\r\n") {
		return false
	}
	total := 0
	for v = strings.TrimSpace(v); len(v) > 0; {
		if v[0] != '<' {
			return false
		}
		token, rest, ok := strings.Cut(v[1:], ">")
		if !ok {
			return false
		}
		v = strings.TrimSpace(rest)
		parts := strings.Fields(token)
		if len(parts) == 0 || len(parts) > 2 {
			return false
		}
		switch parts[0] {
		case "t", "d", "ds":
			if len(parts) != 1 {
				return false
			}
			if parts[0] == "t" {
				total += 4
			}
		case "b":
			if len(parts) != 2 {
				return false
			}
			p, err := hex.DecodeString(strings.TrimPrefix(parts[1], "0x"))
			if err != nil || len(p) == 0 {
				return false
			}
			total += len(p)
		case "r", "rc", "rd", "dz":
			if len(parts) != 2 {
				return false
			}
			n, err := strconv.ParseUint(parts[1], 10, 16)
			if err != nil || n == 0 {
				return false
			}
			total += int(n)
		default:
			return false
		}
		if total > 1500 {
			return false
		}
	}
	return total > 0
}
