// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/fileevent"
)

func TestFirewallReloadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fw4-native.nft")
	p := policyState{Owner: "bfeae70c-ed84-4c20-8b5d-52cf294df28d", tunIndex: 123}
	p.Tun.Name = "obhod-tun"
	stage := path + ".new-" + p.marker()
	missing := func(name string) {
		t.Helper()
		if _, err := os.Lstat(name); !os.IsNotExist(err) {
			t.Fatalf("unexpected %s (%v)", name, err)
		}
	}
	read := func() string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	ok := func() error { return nil }
	rejected := errors.New("nft rejected batch")
	bad := func() error { return rejected }
	if err := p.withReloadFile(path, true, bad); !errors.Is(err, rejected) {
		t.Fatal(err)
	}
	missing(path)
	missing(stage)
	if err := p.withReloadFile(path, true, func() error { missing(path); return nil }); err != nil {
		t.Fatal(err)
	}
	first := read()
	st, err := os.Lstat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("private runtime file required", err)
	}
	var hooks bytes.Buffer
	p.writeHooks(&hooks)
	if !strings.HasSuffix(first, hooks.String()) ||
		strings.Count(first, "insert rule inet fw4 ") != 3 ||
		strings.Count(first, "meta iif 123 iifname \"obhod-tun\"") != 2 ||
		!strings.Contains(first, "meta oif 123 oifname \"obhod-tun\" meta mark 5194313 ") ||
		strings.Count(first, "comment \""+p.marker()+"\"") != 3 {
		t.Fatalf("wrong reload scope: %q", first)
	}
	if err := p.withReloadFile(path, true, ok); err != nil {
		t.Fatal(err)
	}
	if after, err := os.Lstat(path); err != nil || !os.SameFile(st, after) {
		t.Fatal("no-op rewrote file")
	}
	// Respawn with the inherited owner and a new interface number after
	// SIGKILL. A failed update must not publish, including on removal.
	p.tunIndex++
	if err := os.WriteFile(stage, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, add := range []bool{true, false} {
		if err := p.withReloadFile(path, add, bad); !errors.Is(err, rejected) || read() != first {
			t.Fatal("failed nft batch changed runtime hooks", err)
		}
		missing(stage)
	}
	if err := p.withReloadFile(path, true, func() error {
		if read() != first {
			t.Fatal("published hooks early")
		}
		return nil
	}); err != nil || read() != strings.ReplaceAll(first, " 123 ", " 124 ") {
		t.Fatal("respawn", err)
	}
	p.tunIndex = 0 // CleanupRouter has no live TUN.
	if err := p.withReloadFile(path, false, ok); err != nil {
		t.Fatal(err)
	}
	missing(path)
}

func TestFirewallReloadOwnership(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fw4-native.nft")
	p := policyState{Owner: "ours", tunIndex: 12}
	target := path + ".other"
	if err := os.WriteFile(target, []byte("# owner_other\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, link := range []bool{false, true} {
		var err error
		if link {
			err = os.Symlink(target, path)
		} else {
			err = os.Link(target, path)
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, add := range []bool{false, true} {
			err := p.withReloadFile(path, add, func() error { t.Fatal("modified foreign owner"); return nil })
			var problem *config.Problem
			if !errors.As(err, &problem) || problem.Code != "firewall_busy" {
				t.Fatalf("expected ownership failure, got %v", err)
			}
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "# owner_other\n" {
			t.Fatal("foreign hooks changed")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFirewallObserver(t *testing.T) {
	for _, watch := range []bool{false, true} {
		label := "stat"
		if watch {
			label = "inotify"
		}
		t.Run(label, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fw4.state")
			stamp := time.Unix(12345678, 0)
			install := func() {
				tmp := path + ".new"
				if err := os.WriteFile(tmp, []byte("same"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(tmp, stamp, stamp); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(tmp, path); err != nil {
					t.Fatal(err)
				}
			}
			install()
			initial, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			var events <-chan struct{}
			poll := 20 * time.Millisecond
			if watch {
				var closeWatch func()
				events, closeWatch = fileevent.Watch(path)
				defer closeWatch()
				if events == nil {
					t.Fatal("inotify unavailable")
				}
				poll = time.Hour
			}
			var called atomic.Int32
			did := make(chan struct{}, 1)
			stop := followFirewall(path, initial, events, poll, 25*time.Millisecond, func() bool {
				called.Add(1)
				select {
				case did <- struct{}{}:
				default:
				}
				return false
			})
			defer stop()
			if err := os.WriteFile(path+".unrelated", nil, 0600); err != nil {
				t.Fatal(err)
			}
			time.Sleep(70 * time.Millisecond)
			if called.Load() != 0 {
				t.Fatal("unrelated event")
			}
			// Same size and timestamps, different inode.
			install()
			select {
			case <-did:
			case <-time.After(3 * time.Second):
				t.Fatal("replacement not detected")
			}
			time.Sleep(90 * time.Millisecond)
			if calls := called.Load(); calls != 1 {
				t.Fatalf("%d calls for one replacement", calls)
			}
		})
	}
}

func TestFirewallJoinsWriter(t *testing.T) {
	events := make(chan struct{}, 1)
	entered, release, joined := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	stop := followFirewall(filepath.Join(t.TempDir(), "fw4.state"), nil, events, time.Hour, 10*time.Millisecond, func() bool {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		return true
	})
	events <- struct{}{}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		stop()
		t.Fatal("did not start")
	}
	events <- struct{}{}
	go func() { stop(); close(joined) }()
	select {
	case <-joined:
		close(release)
		t.Fatal("cleanup ran ahead of reconcile")
	case <-time.After(40 * time.Millisecond):
	}
	close(release)
	select {
	case <-joined:
	case <-time.After(3 * time.Second):
		t.Fatal("writer never joined")
	}
	if calls.Load() != 1 {
		t.Fatal("late restart during teardown")
	}
}

func TestFirewallBoundedRetries(t *testing.T) {
	events := make(chan struct{}, 1)
	called := make(chan struct{}, 5)
	stop := followFirewall(filepath.Join(t.TempDir(), "fw4.state"), nil, events, 100*time.Millisecond, 5*time.Millisecond, func() bool {
		select {
		case called <- struct{}{}:
		default:
		}
		return true
	})
	defer stop()
	events <- struct{}{}
	for i := 0; i < 3; i++ {
		select {
		case <-called:
		case <-time.After(4 * time.Second):
			t.Fatalf("missing attempt %d", i+1)
		}
	}
	select {
	case <-called:
		t.Fatal("unbounded retries")
	case <-time.After(3200 * time.Millisecond):
	}
}

// A live fw4 reload can outlast the original retry budget. No second
// fw4.state notification is guaranteed when its writer releases the lock.
func TestFirewallRetryAfterLongLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fw4.state")
	lock := filepath.Join(dir, "fw4.lock")
	synctest.Test(t, func(t *testing.T) {
		holder, err := lockFW4(lock, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Close()
		events := make(chan struct{}, 1)
		var attempts, restored atomic.Int32
		stop := followFirewall(path, nil, events, 5*time.Second, 160*time.Millisecond, func() bool {
			attempts.Add(1)
			writer, err := lockFW4(lock, 3*time.Second)
			if err != nil {
				return true
			}
			writer.Close()
			restored.Add(1)
			return false
		})
		defer stop()
		events <- struct{}{}
		time.Sleep(90 * time.Second)
		if attempts.Load() > 3 || restored.Load() != 0 {
			t.Fatal("writer retries under contention", attempts.Load(), restored.Load())
		}
		if err := holder.Close(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(6 * time.Second)
		if restored.Load() != 1 || attempts.Load() != 3 {
			t.Fatal("expected one recovery after unlock within three attempts", attempts.Load(), restored.Load())
		}
		time.Sleep(time.Minute)
		if attempts.Load() != 3 {
			t.Fatal("retried after recovery")
		}
	})
}

func TestFirewallContentionProbe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fw4.lock")
	if fw4Contended(path) {
		t.Fatal("no holder")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("probe created a lock file", err)
	}
	holder, err := lockFW4(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if !fw4Contended(path) || fw4Contended(path+".link") || fw4Contended(dir) {
		t.Fatal("only a competing regular lock must delay recovery")
	}
	if err := holder.Close(); err != nil {
		t.Fatal(err)
	}
	if fw4Contended(path) {
		t.Fatal("uncontended lock")
	}
	f, err := lockFW4(path, 0)
	if err != nil {
		t.Fatal("probe retained the lock", err)
	}
	f.Close()
}

func TestFirewallWaitingStopsOrRearms(t *testing.T) {
	for _, action := range []string{"stop", "new-event"} {
		t.Run(action, func(t *testing.T) {
			dir := t.TempDir()
			holder, err := lockFW4(filepath.Join(dir, "fw4.lock"), 0)
			if err != nil {
				t.Fatal(err)
			}
			defer holder.Close()
			synctest.Test(t, func(t *testing.T) {
				events := make(chan struct{}, 1)
				var calls atomic.Int32
				stop := followFirewall(filepath.Join(dir, "fw4.state"), nil, events, 5*time.Second, 100*time.Millisecond, func() bool {
					return calls.Add(1) <= 2
				})
				defer func() {
					if stop != nil {
						stop()
					}
				}()
				events <- struct{}{}
				time.Sleep(15 * time.Second)
				if calls.Load() != 2 {
					t.Fatal("last attempt spent while blocked", calls.Load())
				}
				want := int32(2)
				if action == "stop" {
					before := time.Now()
					stop()
					stop = nil
					if time.Since(before) > time.Second {
						t.Fatal("stop waited for a probe")
					}
				} else {
					if err := holder.Close(); err != nil {
						t.Fatal(err)
					}
					events <- struct{}{}
					time.Sleep(300 * time.Millisecond)
					want = 3
					if calls.Load() != want {
						t.Fatal("event waited for the old timer")
					}
				}
				time.Sleep(time.Minute)
				if calls.Load() != want {
					t.Fatal("unexpected late writer", calls.Load())
				}
			})
		})
	}
}
