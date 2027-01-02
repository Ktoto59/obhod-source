// SPDX-License-Identifier: GPL-3.0-or-later
package control

import (
	"path/filepath"

	"github.com/fsnotify/fsnotify"
)

func watchDirectory(path string) (<-chan struct{}, func()) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, func() {}
	}
	if w.Add(filepath.Dir(path)) != nil {
		w.Close()
		return nil, func() {}
	}
	events := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(events)
		for {
			select {
			case ev, ok := <-w.Events:
				if !ok {
					return
				}
				if filepath.Clean(ev.Name) == path && ev.Op&(fsnotify.Create|fsnotify.Write|fsnotify.Rename|fsnotify.Remove) != 0 {
					notify(events)
				}
			case _, ok := <-w.Errors:
				if !ok {
					return
				}
				notify(events)
			}
		}
	}()
	return events, func() { w.Close(); <-done }
}
