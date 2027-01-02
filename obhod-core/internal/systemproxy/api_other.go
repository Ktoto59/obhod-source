// SPDX-License-Identifier: GPL-3.0-or-later
//go:build !windows || !amd64

package systemproxy

import "github.com/Ktoto59/obhod-source/obhod-core/internal/config"

const Available = false

func Run(action, path string, port int) error {
	return config.Fail("unsupported", "system-proxy", "requires Windows amd64")
}
