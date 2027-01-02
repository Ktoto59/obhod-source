// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/fileevent"
	"golang.org/x/sys/unix"
)

// A post-ruleset include in the OpenWrt package closes the window between
// fw4 replacing its chains and our observer reconciling them. It is private
// runtime state, never a change to UCI. The caller holds fw4.lock until both
// the nft transaction and the atomic publication have finished.
func (p *policyState) withReloadFile(path string, add bool, apply func() error) error {
	failed := config.Fail("firewall_failed", "$.tun.selective", "cannot update fw4 runtime hooks")
	busy := config.Fail("firewall_busy", "$.tun.selective", "foreign fw4 runtime hooks")
	header := []byte("# " + p.marker() + "\n")
	var current []byte
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Size() > 2048 {
			return busy
		}
		current, err = os.ReadFile(path)
		if err != nil || !bytes.HasPrefix(current, header) {
			return busy
		}
	} else if !os.IsNotExist(err) {
		return failed
	}
	// The owner UUID survives a SIGKILL. Bound staging to one private name
	// for this owner and keep it outside the include glob.
	tmp := path + ".new-" + p.marker()
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return failed
	}
	if !add {
		if err := apply(); err != nil {
			return err
		}
		if current != nil && os.Remove(path) != nil {
			return failed
		}
		return nil
	}
	if p.tunIndex <= 0 {
		return failed
	}
	// A disappearing TUN must not authorize another interface of the
	// same name during a crash. Recompute its index on every new start.
	var next bytes.Buffer
	next.Write(header)
	p.writeHooks(&next)
	if bytes.Equal(current, next.Bytes()) {
		return apply()
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return failed
	}
	defer os.Remove(tmp)
	_, err = f.Write(next.Bytes())
	if f.Close() != nil || err != nil {
		return failed
	}
	if err := apply(); err != nil {
		return err
	}
	if os.Rename(tmp, path) != nil {
		return failed
	}
	return nil
}

// OpenWrt's "fw4 restart" replaces the input and forward chains even
// without a config.change / WAN event. Both supported versions publish
// fw4.state while holding fw4.lock. A change is a hint only: reconciliation
// acquires the lock and reads the live rules and owner again. Never read
// settings, switch snapshots, or start a process to replay a user's apply.
func (d *Driver) installSelective(p *policyState) error {
	const path = "/var/run/fw4.state"
	_, err := os.Stat("/sbin/fw4")
	openWrt := !errors.Is(err, os.ErrNotExist)
	var events <-chan struct{}
	var closeWatch func()
	var previous os.FileInfo
	if openWrt {
		// Subscribe before initial installation so a restart between that
		// transaction and the ready notification cannot go unnoticed.
		events, closeWatch = fileevent.Watch(path)
		previous, _ = os.Lstat(path)
	}
	if err := p.installInitial(d.engine.Config()); err != nil {
		if closeWatch != nil {
			closeWatch()
		}
		return err
	}
	d.engine.SetNetwork(p)
	if openWrt {
		stop := followFirewall(path, previous, events, 5*time.Second, 160*time.Millisecond, func() bool {
			// The same writer serializes apply, explicit and automatic reconcile.
			r := d.engine.Reconcile()
			return r.Error != nil && r.Error.Code == "firewall_failed"
		})
		// Driver cleanup is LIFO. Join before removing any owned rules.
		d.cleanup = append(d.cleanup, func() {
			stop()
			closeWatch()
		})
	}
	return nil
}

func sameState(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return os.SameFile(a, b) && a.ModTime() == b.ModTime() && a.Size() == b.Size()
}

// fw4Contended is an advisory check before spending the last retry. It
// never creates the lock file. Any error except a competing writer leaves
// the decision to the normal transaction, which locks and reads everything
// again under the engine writer. Never hold this probe across reconcile.
func fw4Contended(path string) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if s, err := f.Stat(); err != nil || !s.Mode().IsRegular() {
		return false
	}
	return errors.Is(unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB), unix.EWOULDBLOCK)
}

// One debouncer and one stat fallback per live selective driver. The
// fallback never invokes nft for an unchanged file. A new event starts
// a fresh, bounded retry budget. Ownership conflicts are never retried.
func followFirewall(path string, previous os.FileInfo, events <-chan struct{}, poll, settle time.Duration, reconcile func() bool) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(poll)
		defer tick.Stop()
		timer := time.NewTimer(settle)
		timer.Stop()
		defer timer.Stop()
		retries := 0
		for {
			select {
			case <-stop:
				return
			case _, ok := <-events:
				if !ok {
					events = nil
				}
				retries = 0
				timer.Reset(settle)
				continue
			case <-tick.C:
				now, _ := os.Lstat(path)
				if sameState(previous, now) {
					continue
				}
				retries = 0
				timer.Stop()
			case <-timer.C:
			}
			// fw4.state can be published long before fw4 releases its
			// lock. Unlocking does not generate another state change.
			// Wait outside the writer with the existing timer. A new
			// event or stop still interrupts the wait.
			const maxRetries = 2
			if retries == maxRetries && fw4Contended(filepath.Join(filepath.Dir(path), "fw4.lock")) {
				timer.Reset(poll)
				continue
			}
			select {
			case <-stop:
				return
			default:
			}
			previous, _ = os.Lstat(path)
			if reconcile() && retries < maxRetries {
				retries++
				timer.Reset(time.Duration(retries) * time.Second)
			}
		}
	}()
	return func() { close(stop); <-done }
}
