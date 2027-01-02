//go:build !with_quic

// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import "github.com/Ktoto59/obhod-source/obhod-core/internal/config"

const QUIC = false

func newQUIC(_ config.Node, path string, _ DialFunc) (*Outbound, error) {
	return nil, config.Fail("unsupported", path+".type", "requires with_quic build")
}
