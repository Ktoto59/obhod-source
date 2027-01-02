// SPDX-License-Identifier: GPL-3.0-or-later
package router

import (
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
)

func Run(action, path string) core.Reply { return core.Failure(config.Unsupported("router")) }
