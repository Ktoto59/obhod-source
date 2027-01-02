//go:build !with_wireguard || !with_gvisor

// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import "github.com/Ktoto59/obhod-source/obhod-core/internal/config"

const WireGuard = false
const AWG = false

func newWireGuard(_ config.Node, path string, _ DialFunc) (*Outbound, error) {
	return nil, config.Fail("unsupported", path+".type", "requires with_wireguard and with_gvisor build")
}
