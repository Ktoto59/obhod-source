//go:build with_wireguard && with_gvisor && !with_awg

// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"strings"
)

const AWG = false

func startAWG(*wireNIC, *wireLink) wireDevice                     { return nil }
func addAWG(_ *config.AWG, path string, _ *strings.Builder) error { return config.Unsupported(path) }
