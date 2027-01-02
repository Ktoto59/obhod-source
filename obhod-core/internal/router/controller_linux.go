// SPDX-License-Identifier: GPL-3.0-or-later
// Package router bridges /etc/obhod/settings.json with the running process.
// The caller owns OpenWrt's existing operation lease. An intent file makes
// projection of the core's last durable commit resumable after power loss.
package router

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/control"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/device"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	"github.com/gofrs/uuid/v5"
)

const maxSettings = 192 << 10
const settings = "/etc/obhod/settings.json"
const previous = "/etc/obhod/native-previous.json"
const confirmed = "/etc/obhod/native-confirmed.json"
const intent = "/etc/obhod/native-intent.json"
const run = "/var/run/obhod/"
const runtimeConfig = run + "native.json"

type saved struct {
	Version              int             `json:"version"`
	Backend              string          `json:"backend,omitempty"`
	Profile              json.RawMessage `json:"profile"`
	Options              json.RawMessage `json:"options"`
	Legacy               json.RawMessage `json:"config"`
	Subscription         json.RawMessage `json:"subscription,omitempty"`
	SubscriptionRevision string          `json:"subscriptionRevision,omitempty"`
	Edit                 string          `json:"nativeRevision,omitempty"`
	Session              string          `json:"nativeSession,omitempty"`
	Active               string          `json:"nativeActive,omitempty"`
	Pending              string          `json:"nativePending,omitempty"`
}
type transaction struct {
	Before    string
	Pending   string
	Next      *saved
	Backup    *saved
	Confirmed *saved
}

var invalid = config.Invalid("settings", "invalid or incomplete router settings")
var failed = config.Fail("commit_failed", "settings", "cannot commit settings, check storage")
var conflict = config.Fail("conflict", "nativeRevision", "profile or active revision changed")
var recovery = config.Fail("recovery_failed", "settings", "cannot safely restore committed profile")

func newID() string                 { return uuid.Must(uuid.NewV4()).String() }
func journal(session string) string { return "/etc/obhod/native-" + session + ".state" }
func exists(path string) bool       { _, err := os.Stat(path); return err == nil }
func load(path string) (*saved, error) {
	raw, err := config.ReadFile(path, maxSettings+2048)
	if err != nil {
		return nil, err
	}
	var s saved
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if !json.Valid(raw) || d.Decode(&s) != nil || s.Version != 1 || len(s.Profile) == 0 || len(s.Options) == 0 || s.Backend != "" && s.Backend != "native" && s.Backend != "sing-box" {
		return nil, invalid
	}
	return &s, nil
}
func put(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil || persist.Atomic(path, data) != nil {
		return failed
	}
	return nil
}
func drop(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return failed
	}
	return nil
}
func current() (*saved, error) {
	if !exists(settings) {
		return &saved{}, nil
	}
	return load(settings)
}
func (s *saved) valid() bool {
	return s.Backend == "native" && config.ID(s.Edit) && config.ID(s.Active) && config.ID(s.Session) && (s.Pending == "" || config.ID(s.Pending))
}
func (s *saved) sameProfile(other *saved) bool {
	canon := func(v saved) any {
		v.Edit = ""
		v.Session = ""
		v.Active = ""
		v.Pending = ""
		var x any
		data, _ := json.Marshal(v)
		json.Unmarshal(data, &x)
		return x
	}
	return reflect.DeepEqual(canon(*s), canon(*other))
}
func (s *saved) live() (*saved, error) {
	if s.Pending != "" {
		return load(confirmed)
	}
	return s, nil
}
func recorded(session string) (string, string, error) {
	if !config.ID(session) {
		return "", "", recovery
	}
	j, err := (persist.File{Path: journal(session)}).Read()
	if err != nil {
		return "", "", recovery
	}
	var a, p struct {
		ID string `json:"revision"`
	}
	if len(j.Active) > 0 && json.Unmarshal(j.Active, &a) != nil || len(j.Pending) > 0 && json.Unmarshal(j.Pending, &p) != nil {
		return "", "", recovery
	}
	return a.ID, p.ID, nil
}
func complete(tx *transaction) error {
	if tx.Backup != nil {
		if err := put(previous, tx.Backup); err != nil {
			return err
		}
	}
	if tx.Confirmed != nil {
		if err := put(confirmed, tx.Confirmed); err != nil {
			return err
		}
	} else if err := drop(confirmed); err != nil {
		return err
	}
	if err := put(settings, tx.Next); err != nil {
		return err
	}
	return drop(intent)
}
func recoverIntent() error {
	if !exists(intent) {
		return nil
	}
	data, err := config.ReadFile(intent, 4*maxSettings)
	if err != nil {
		return recovery
	}
	var tx transaction
	if json.Unmarshal(data, &tx) != nil || tx.Next == nil || !tx.Next.valid() {
		return recovery
	}
	var active, pending string
	if exists(run + "ready") {
		status := call("status", nil, "", "")
		if status.PID == 0 {
			return recovery
		}
		active, pending = status.Active, status.Pending
	} else {
		active, pending, err = recorded(tx.Next.Session)
		if err != nil {
			return err
		}
	}
	if active == tx.Next.Active && pending == tx.Next.Pending {
		return complete(&tx)
	}
	if active != tx.Before || pending != tx.Pending {
		return recovery
	}
	return drop(intent)
}

func call(op string, raw []byte, base, revision string) core.Reply {
	return control.Call(control.Default, control.Request{IPC: core.IPC, Command: op, Base: base, Revision: revision, Config: raw, Managed: true, Settled: op == "status"})
}
func ok(result string) core.Reply { return core.Reply{IPC: core.IPC, Result: result} }
func commit(tx *transaction, op string, doc []byte, revision string) core.Reply {
	if err := put(intent, tx); err != nil {
		return core.Failure(err)
	}
	base := tx.Before
	if op == "apply" && tx.Pending != "" {
		base = tx.Pending
	}
	reply := call(op, doc, base, revision)
	if reply.Error != nil && reply.Error.Code == "unavailable" {
		actual := call("status", nil, "", "")
		if actual.PID > 0 && actual.Active == tx.Next.Active && actual.Pending == tx.Next.Pending {
			reply = actual
		}
	}
	// A snapshot swap can succeed before the final nft transaction.
	// Confirm the recovered policy and exact revision before reporting success.
	if reply.NetworkPending {
		fixed := call("reconcile", nil, "", "")
		if fixed.Error != nil || fixed.Active == tx.Next.Active && fixed.Pending == tx.Next.Pending {
			reply = fixed
		}
	}
	// A matching receipt is issued only after the durable core commit.
	// Do not decompress and parse three large documents just for their IDs.
	if reply.Active == tx.Next.Active && reply.Pending == tx.Next.Pending && reply.PID > 0 {
		if err := complete(tx); err != nil {
			return core.Failure(err)
		}
	} else if err := recoverIntent(); err != nil {
		return core.Failure(err)
	}
	if reply.Error != nil {
		return reply
	}
	if reply.Active != tx.Next.Active || reply.Pending != tx.Next.Pending {
		return core.Failure(conflict)
	}
	if len(doc) > 0 && reply.Pending == "" {
		_ = persist.Atomic(runtimeConfig, doc)
	}
	return reply
}
func apply(s, next *saved, action string) core.Reply {
	if next.Backend != "native" || s.Edit != next.Edit {
		return core.Failure(conflict)
	}
	running := exists(run + "ready")
	if running && !s.valid() {
		return core.Failure(conflict)
	}
	if !running && exists(run+"run-pid") {
		return core.Failure(config.Fail("unavailable", "ipc", "service is recovering"))
	}
	if !running && action == "reload" {
		return ok("stopped")
	}
	if !running && s.valid() && s.sameProfile(next) {
		return ok("noop")
	}
	next.Edit = newID()
	next.Active = next.Edit
	next.Pending = ""
	next.Session = next.Edit
	if running {
		next.Session = s.Session
		// Content-only refreshes must not invalidate an unrelated LuCI draft.
		if s.sameProfile(next) {
			next.Edit = s.Edit
		}
	}
	base := ""
	if running {
		base = s.Active
		if s.Pending != "" {
			base = s.Pending
		}
	}
	doc, err := document(next, next.Active, base, true)
	if err != nil {
		return core.Failure(err)
	}
	if !running {
		result := core.Validate(doc)
		if result.Error != nil {
			return result
		}
		if err := put(settings, next); err != nil {
			return core.Failure(err)
		}
		if s.valid() {
			_ = drop(journal(s.Session))
		}
		_ = drop(confirmed)
		_ = drop(previous)
		return ok("saved")
	}
	status := call("status", nil, "", "")
	if status.PID == 0 {
		return status
	}
	if status.Active != s.Active || status.Pending != s.Pending {
		return core.Failure(conflict)
	}
	plan := call("plan", doc, base, "")
	if plan.Error != nil {
		return plan
	}
	if plan.Result == "noop" {
		if s.Pending != "" && (plan.Plan == nil || len(plan.Plan.Restart) == 0) {
			return core.Failure(config.Fail("conflict", "nativePending", "discard or explicitly restart pending settings first"))
		}
		result := call("apply", doc, base, "")
		if result.Error != nil {
			return result
		}
		if !s.sameProfile(next) {
			next.Active = s.Active
			next.Pending = s.Pending
			if err := put(settings, next); err != nil {
				return core.Failure(err)
			}
		}
		return result
	}
	old, err := s.live()
	if err != nil {
		return core.Failure(recovery)
	}
	tx := &transaction{Before: s.Active, Pending: s.Pending, Next: next, Backup: old}
	if plan.Plan != nil && len(plan.Plan.Restart) > 0 {
		next.Pending = next.Active
		next.Active = s.Active
		tx.Backup = nil
		tx.Confirmed = old
	}
	return commit(tx, "apply", doc, "")
}
func undo(s *saved) core.Reply {
	if !s.valid() || !exists(run+"ready") {
		return core.Failure(conflict)
	}
	path, op := previous, "rollback"
	if s.Pending != "" {
		path, op = confirmed, "discard"
	}
	back, err := load(path)
	if err != nil || !back.valid() {
		return core.Failure(config.Fail("no_previous", "settings", "previous settings unavailable"))
	}
	back.Edit = newID()
	back.Session = s.Session
	back.Pending = ""
	back.Active = back.Edit
	tx := &transaction{Before: s.Active, Pending: s.Pending, Next: back, Backup: s}
	rev := back.Edit
	if op == "discard" {
		tx.Backup = nil
		back.Active = s.Active
		rev = s.Pending
	} else {
		plan := call("plan-rollback", nil, s.Active, rev)
		if plan.Error != nil {
			return plan
		}
		if plan.Plan != nil && len(plan.Plan.Restart) > 0 {
			back.Active, back.Pending = s.Active, rev
			tx.Confirmed = s
			tx.Backup = nil
		}
	}
	return commit(tx, op, nil, rev)
}
func prepare(s *saved, confirm bool) error {
	if !s.valid() {
		return invalid
	}
	a, p, err := recorded(s.Session)
	if err != nil {
		return err
	}
	if a == "" {
		if s.Session != s.Active || s.Pending != "" {
			return recovery
		}
		doc, err := document(s, s.Active, "", true)
		if err != nil {
			return err
		}
		if r := core.Validate(doc); r.Error != nil {
			return r.Error
		}
		if err = persist.Atomic(runtimeConfig, doc); err != nil {
			return failed
		}
	} else {
		if a != s.Active || p != s.Pending {
			return recovery
		}
		// Existing sessions recover the exact materialized sets from the journal.
		if err = put(runtimeConfig, struct{}{}); err != nil {
			return err
		}
	}
	if err = drop(run + "native.confirm"); err != nil {
		return err
	}
	if confirm && s.Pending != "" {
		old, err := s.live()
		if err != nil {
			return recovery
		}
		tx := &transaction{Before: s.Active, Pending: s.Pending, Next: s, Backup: old}
		s.Active = s.Pending
		s.Pending = ""
		if err := put(intent, tx); err != nil {
			return err
		}
		if err := put(run+"native.confirm", true); err != nil {
			return err
		}
	}
	live, err := s.live()
	if err != nil {
		return recovery
	}
	// Supply the existing DNS guard with validated LAN names, never a graph
	// supplied by the browser. No sing-box bootstrap or Clash listener.
	var opts struct {
		Interfaces []string `json:"interfaces"`
	}
	if json.Unmarshal(live.Options, &opts) != nil {
		return invalid
	}
	cfg := map[string]any{"backend": "native", "options": live.Options, "inbounds": []any{map[string]any{"type": "tun", "include_interface": opts.Interfaces}}}
	if err := put(run+"config.json", cfg); err != nil {
		return err
	}
	if err = persist.Atomic(run+"native.state", []byte(journal(s.Session))); err != nil {
		return failed
	}
	return nil
}
func Run(action, path string) core.Reply {
	if action == "preflight" {
		// Do this before recovery. The running sing-box service retains its
		// settings, journal, tun, DNS and process. Only the Native list cache
		// may be populated. Never bind a listener or project new settings.
		if exists(intent) {
			return core.Failure(conflict)
		}
		return preflight(settings)
	}
	if action == "cleanup" {
		lock, err := control.Listen(control.Default)
		if err != nil {
			return core.Failure(conflict)
		}
		defer lock.Close()
		if err = device.CleanupRouter(run); err != nil {
			return core.Failure(err)
		}
		return ok("stopped")
	}
	if err := recoverIntent(); err != nil {
		return core.Failure(err)
	}
	s, err := current()
	if err != nil {
		return core.Failure(err)
	}
	switch action {
	case "apply", "refresh":
		next, err := load(path)
		if err != nil {
			return core.Failure(err)
		}
		return apply(s, next, action)
	case "reload":
		if !s.valid() {
			return core.Failure(invalid)
		}
		if !exists(run + "ready") {
			return ok("stopped")
		}
		if result := call("reconcile", nil, "", ""); result.Error != nil {
			return result
		}
		if s.Pending != "" {
			return ok("pending")
		}
		next := *s
		return apply(s, &next, action)
	case "rollback":
		return undo(s)
	case "check":
		if !s.valid() {
			return core.Failure(invalid)
		}
		if exists(run + "ready") {
			status := call("status", nil, "", "")
			if status.PID == 0 || status.Active != s.Active || status.Pending != s.Pending {
				return core.Failure(conflict)
			}
			return ok("running")
		}
		doc, err := document(s, s.Edit, "", false)
		if err != nil {
			return core.Failure(err)
		}
		return core.Validate(doc)
	case "prepare", "confirm":
		if err := prepare(s, action == "confirm"); err != nil {
			return core.Failure(err)
		}
	case "recover":
		if !s.valid() {
			return core.Failure(invalid)
		}
	case "feed":
		if err := feed(s, path); err != nil {
			return core.Failure(err)
		}
	case "due":
		if !s.valid() || s.Pending != "" || !exists(run+"ready") {
			return ok("idle")
		}
		if !needsLists(s, time.Now()) {
			return ok("idle")
		}
		next := *s
		return apply(s, &next, "reload")
	default:
		return core.Failure(config.Invalid("action", "unknown router action"))
	}
	return ok("ready")
}

func preflight(path string) core.Reply {
	s, err := load(path)
	if err != nil {
		return core.Failure(err)
	}
	if s.Backend == "native" || s.Edit != "" || s.Session != "" || s.Pending != "" || s.Active != "" {
		return core.Failure(conflict)
	}
	s.Active = newID()
	doc, err := document(s, s.Active, "", true)
	if err != nil {
		return core.Failure(err)
	}
	return core.Validate(doc)
}
