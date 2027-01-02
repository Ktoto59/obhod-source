// SPDX-License-Identifier: GPL-3.0-or-later
// Package fileevent provides coalesced notifications of committed file changes.
package fileevent

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Inotify writes records into an arbitrary byte buffer. In particular on
// MIPS, overlaying *unix.InotifyEvent on an unaligned record can SIGBUS.
// A short record, overflow or lost directory calls for a complete re-read.
func Changed(raw []byte, name string) bool {
	const header = unix.SizeofInotifyEvent
	for len(raw) > 0 {
		if len(raw) < header {
			return true
		}
		length := binary.NativeEndian.Uint32(raw[12:16])
		raw = raw[header:]
		if length == 0 || length > uint32(len(raw)) {
			return true
		}
		entry, _, ok := bytes.Cut(raw[:length], []byte{0})
		if !ok || string(entry) == name {
			return true
		}
		raw = raw[length:]
	}
	return false
}

// Watch subscribes to the parent so atomic replacement does not remove the watch.
// A nil result asks the caller to rely on its periodic fallback.
func Watch(path string) (<-chan struct{}, func()) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, func() {}
	}
	const mask = unix.IN_ONLYDIR | unix.IN_CREATE | unix.IN_CLOSE_WRITE | unix.IN_MODIFY | unix.IN_DELETE | unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF
	if _, err = unix.InotifyAddWatch(fd, filepath.Dir(path), mask); err != nil {
		unix.Close(fd)
		return nil, func() {}
	}
	name := filepath.Base(path)
	reader := os.NewFile(uintptr(fd), "file-inotify")
	events := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(events)
		var buf [8192]byte
		for {
			n, err := reader.Read(buf[:])
			if err != nil {
				return
			}
			if Changed(buf[:n], name) {
				select {
				case events <- struct{}{}:
				default:
				}
			}
		}
	}()
	return events, func() { reader.Close(); <-done }
}
