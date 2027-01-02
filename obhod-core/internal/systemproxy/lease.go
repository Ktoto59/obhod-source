// SPDX-License-Identifier: GPL-3.0-or-later
// Package systemproxy owns the per-user WinINet LAN proxy while the desktop
// selects system-proxy. It is never called by the network data plane.
package systemproxy

import (
	"encoding/json"
	"errors"
	"os"
	"strconv"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
)

type options struct {
	Flags          uint32
	Server, Bypass string
}

type lease struct {
	Port     int
	Previous options
}

func (l lease) owned() options {
	return options{3, "127.0.0.1:" + strconv.Itoa(l.Port), "<local>;localhost;127.*"}
}

type api interface {
	read() (options, error)
	set(options) error
	notify() error
}

var (
	failed   = config.Fail("recovery_failed", "system-proxy", "cannot recover per-user proxy options")
	conflict = config.Fail("conflict", "system-proxy", "proxy changed outside Obhod")
)

func save(a api, old, next options) error {
	// WinINet has no CAS. Check immediately before setting the entire option
	// list in one call, then verify what Windows accepted before confirming.
	actual, err := a.read()
	if err != nil {
		return failed
	}
	if actual != old {
		return conflict
	}
	if old != next && a.set(next) != nil {
		return failed
	}
	if a.notify() != nil {
		return failed
	}
	actual, err = a.read()
	if err != nil {
		return failed
	}
	if actual != next {
		return conflict
	}
	return nil
}

func restore(a api, f persist.File, l lease, cur options) error {
	own := l.owned()
	if cur.Server == own.Server {
		next := l.Previous
		// Preserve independent changes to the bypass list and manual flags.
		if cur.Bypass != own.Bypass {
			next.Bypass = cur.Bypass
		}
		if cur.Flags != own.Flags {
			next.Flags = cur.Flags
		}
		if err := save(a, cur, next); err != nil {
			return err
		}
	} else if cur.Server == l.Previous.Server && a.notify() != nil {
		// Previous owner may have died after setting, before notification.
		return failed
	}
	// If a different application owns the server, all its options stay intact.
	if err := os.Remove(f.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return failed
	}
	return nil
}

func change(a api, f persist.File, action string, port int) error {
	if f.Path == "" || (action != "restore" && (action != "enable" && action != "check" || port < 1 || port > 65535)) {
		return config.Invalid("system-proxy", "invalid action, port or state path")
	}
	j, err := f.Read()
	if err != nil {
		return failed
	}
	var l lease
	if len(j.Active) > 0 && (json.Unmarshal(j.Active, &l) != nil || l.Port < 1 || l.Port > 65535) {
		return failed
	}
	if l.Port == 0 && action == "restore" {
		return nil
	}
	cur, err := a.read()
	if err != nil {
		return failed
	}
	if action == "restore" {
		return restore(a, f, l, cur)
	}
	if l.Port != 0 || action == "check" {
		if port != l.Port || cur != l.owned() {
			return conflict
		}
		return nil // crash recovery reuses the original backup without a direct gap
	}
	l = lease{port, cur}
	data, err := json.Marshal(l)
	if err != nil || f.Write(persist.Journal{Active: data}) != nil {
		return failed
	}
	if err := save(a, cur, l.owned()); err != nil {
		if current, e := a.read(); e != nil || restore(a, f, l, current) != nil {
			return failed
		}
		return err
	}
	return nil
}
