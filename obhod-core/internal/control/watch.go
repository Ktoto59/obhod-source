// SPDX-License-Identifier: GPL-3.0-or-later
package control

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
)

// Only the manifest commits a batch. Publish immutable lists first, write the
// hashes and a new base/revision into the manifest, then atomically rename it.
// Renaming a draft or a list on its own cannot activate a partial batch.
func (s *Server) Watch(ctx context.Context, initial []byte) {
	var events <-chan struct{}
	path, err := filepath.Abs(s.Source)
	if err == nil {
		var closeWatch func()
		events, closeWatch = watchDirectory(path)
		defer closeWatch()
	}
	s.observe(ctx, sha256.Sum256(initial), events, 2*time.Second, 160*time.Millisecond)
}

// One event is enough to schedule a full read. Never block the reader on
// a slow filesystem or an update which is already in progress.
func notify(events chan<- struct{}) {
	select {
	case events <- struct{}{}:
	default:
	}
}

func (s *Server) observe(ctx context.Context, done [32]byte, events <-chan struct{}, interval, delay time.Duration) {
	// A stable second read covers missed rename events, watcher overflow and
	// filesystems without notifications. No retry storm for a broken revision.
	poll := time.NewTicker(interval)
	defer poll.Stop()
	debounce := time.NewTimer(delay)
	defer debounce.Stop()
	seen := done
	retries := 0
	missing := false
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-events:
			if !ok {
				events = nil
			}
			debounce.Reset(delay)
			continue
		case <-poll.C:
		case <-debounce.C:
		}
		raw, err := config.ReadFile(s.Source, config.MaxDocument)
		if err != nil {
			if !missing {
				if retries < 2 {
					retries++
					debounce.Reset(delay)
					continue
				}
				s.Engine.Reject(err)
				missing = true
			}
			continue
		}
		if missing {
			missing = false
			retries = 0
		}
		now := sha256.Sum256(raw)
		if now == done {
			seen = done
			retries = 0
			continue
		}
		if now != seen {
			seen = now
			retries = 0
			debounce.Reset(delay)
			continue
		}
		if ctx.Err() != nil {
			return
		}
		r := s.Engine.Change("apply", raw, "", "")
		if r.Error != nil && (r.Error.Code == "read_failed" || r.Error.Code == "invalid_config") && retries < 2 {
			retries++
			debounce.Reset(delay)
			continue
		}
		done = now
		retries = 0
	}
}
