// SPDX-License-Identifier: GPL-3.0-or-later
package systemproxy

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
)

type mock struct {
	current                      options
	reads, writes, notifications int
	stop                         int
	broken                       int
}

var down = errors.New("offline")

func (m *mock) read() (options, error) {
	m.reads++
	if m.stop == m.reads {
		panic(down)
	}
	if m.broken == m.reads {
		return options{}, down
	}
	return m.current, nil
}
func (m *mock) set(v options) error {
	m.writes++
	if m.broken == 4 {
		return down
	}
	m.current = v
	if m.stop == 4 {
		panic(down)
	}
	return nil
}
func (m *mock) notify() error {
	m.notifications++
	if m.stop == 5 {
		panic(down)
	}
	if m.broken == 5 {
		m.broken = 0
		return down
	}
	return nil
}
func private(t *testing.T) persist.File {
	return persist.File{Path: filepath.Join(t.TempDir(), "native-proxy.state")}
}

var old = options{11, "sensitive.test:1000", "old.test"}

func interrupt(t *testing.T, m *mock, f persist.File, op string) {
	defer func() {
		if recover() != down {
			t.Fatal("interruption not reached")
		}
	}()
	change(m, f, op, 20080)
}
func TestRestoreAtEachStep(t *testing.T) {
	for _, op := range []string{"enable", "restore"} {
		for stop := 1; stop <= 5; stop++ {
			f := private(t)
			m := &mock{current: old}
			if op == "restore" {
				if err := change(m, f, "enable", 20080); err != nil {
					t.Fatal(err)
				}
				m.reads = 0
			}
			m.stop = stop
			interrupt(t, m, f, op)
			m.stop = 0
			for range 2 {
				if err := change(m, f, "restore", 0); err != nil || m.current != old {
					t.Fatalf("%s %d err=%v", op, stop, err)
				}
			}
		}
	}
}
func TestOwnedAndExternalChanges(t *testing.T) {
	for _, action := range []string{"same", "bypass", "flags", "server"} {
		m := &mock{current: old}
		f := private(t)
		if err := change(m, f, "enable", 20080); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "windows" {
			b, err := os.ReadFile(f.Path)
			if err != nil || bytes.Contains(b, []byte("sensitive.test")) {
				t.Fatal("unprotected backup")
			}
		}
		if change(m, f, "enable", 20080) != nil || change(m, f, "check", 20080) != nil || m.writes != 1 {
			t.Fatal("recovery changed proxy")
		}
		if change(m, f, "enable", 20081) != conflict {
			t.Fatal("different port accepted")
		}
		want := old
		switch action {
		case "bypass":
			m.current.Bypass = "manual.test"
			want.Bypass = m.current.Bypass
		case "flags":
			m.current.Flags = 1
			want.Flags = 1
		case "server":
			m.current = options{2, "external.test:1980", "personal"}
			want = m.current
		}
		if action != "same" && change(m, f, "check", 20080) != conflict {
			t.Fatal("external change undetected")
		}
		if err := change(m, f, "restore", 0); err != nil || m.current != want {
			t.Fatalf("failed restore %s: %v", action, err)
		}
	}
}
func TestFailureKeepsOrRestores(t *testing.T) {
	for step := 1; step <= 5; step++ {
		f := private(t)
		m := &mock{current: old, broken: step}
		if err := change(m, f, "enable", 20080); err == nil || m.current != old {
			t.Fatalf("step %d err=%v", step, err)
		}
	}
	f := private(t)
	m := &mock{current: old}
	if change(m, f, "enable", 20080) != nil {
		t.Fatal("enable")
	}
	if os.WriteFile(f.Path, []byte("truncated"), 0600) != nil {
		t.Fatal("fixture")
	}
	if change(m, f, "restore", 0) != failed || m.current == old {
		t.Fatal("corrupt journal ignored")
	}
}
