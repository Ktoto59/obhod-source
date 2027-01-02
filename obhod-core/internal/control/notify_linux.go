// SPDX-License-Identifier: GPL-3.0-or-later
package control

import "github.com/Ktoto59/obhod-source/obhod-core/internal/fileevent"

func watchDirectory(path string) (<-chan struct{}, func()) {
	return fileevent.Watch(path)
}
