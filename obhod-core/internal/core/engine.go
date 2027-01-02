// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/budget"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/owner"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/resolver"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
	M "github.com/sagernet/sing/common/metadata"
)

const IPC = 1
const Version = "0.2.0-experimental"

// Shared by all targets in one reproducible matrix. The distribution
// manifest identifies each exact profile and platform by SHA-256.
const BuildID = "0.2.0-exp.8"

type Reply struct {
	Managed        bool                    `json:"managed,omitempty"`
	NetworkPending bool                    `json:"networkPending,omitempty"`
	Operation      uint64                  `json:"operation,omitempty"`
	IPC            int                     `json:"ipc"`
	Result         string                  `json:"result"`
	Error          *config.Problem         `json:"error,omitempty"`
	Active         string                  `json:"active,omitempty"`
	Pending        string                  `json:"pending,omitempty"`
	PendingRestart []string                `json:"pendingRestart,omitempty"`
	Saved          string                  `json:"saved,omitempty"`
	Generation     uint64                  `json:"generation,omitempty"`
	DurationUS     int64                   `json:"durationUs"`
	PID            int                     `json:"pid,omitempty"`
	Started        string                  `json:"started,omitempty"`
	TCP            int                     `json:"tcp"`
	UDP            int                     `json:"udp"`
	Old            int                     `json:"oldFlows"`
	Plan           *Plan                   `json:"plan,omitempty"`
	Memory         *Metrics                `json:"metrics,omitempty"`
	LogLevel       string                  `json:"logLevel,omitempty"`
	Events         []Event                 `json:"events,omitempty"`
	Groups         map[string]*GroupStatus `json:"groups,omitempty"`
}
type Metrics struct {
	Heap           uint64 `json:"heap"`
	Total          uint64 `json:"totalAlloc"`
	Mallocs        uint64 `json:"mallocs"`
	GC             uint32 `json:"gc"`
	Pause          uint64 `json:"pauseNs"`
	Goroutines     int    `json:"goroutines"`
	ProbeTimers    int32  `json:"probeTimers"`
	OldGenerations int    `json:"oldGenerations"`
	HeldOutbounds  int    `json:"heldOutbounds"`
}

func Failure(err error) Reply { return Reply{IPC: IPC, Result: "error", Error: config.Public(err)} }

type Store interface {
	Read() (persist.Journal, error)
	Write(persist.Journal) error
}

// Network changes are serialized with the durable commit. Stage can install
// a temporary fail-closed filter. Publish and Restore never touch live locks.
type Network interface {
	Stage(before, after *config.Config) (publish, restore func() error, err error)
	Reconcile(*config.Config) error
}
type Engine struct {
	current  atomic.Pointer[snapshot]
	activity activity
	// writer does not guard any traffic. live only guards registration and publication.
	writer         sync.Mutex
	live           sync.Mutex
	flows          map[*Lease]struct{}
	tcp, udp       int
	store          Store
	network        Network
	networkPending atomic.Bool
	operation      uint64
	journal        persist.Journal
	pending        string
	pendingRestart []string
	pendingDigest  [32]byte
	started        string
	last           Reply
	needsCommit    bool
	closed         bool
	direct         transport.DialFunc
	fake           *resolver.Fake
	done           chan struct{}
	wake           chan struct{}
	probes         sync.WaitGroup
	checking       *probeRun // guarded by live, at most one active group
	probeTimers    atomic.Int32
	start          sync.Once
}

func candidate(raw []byte) (*config.Config, error) {
	return candidateWithPrevious(raw, nil)
}
func candidateWithPrevious(raw []byte, prev *snapshot) (*config.Config, error) {
	if int64(len(raw))*6+(1<<20) > budget.Available() {
		return nil, config.Fail("resource_limit", "$.limits.memoryMiB", "insufficient available system memory for candidate")
	}
	c, err := config.Parse(raw)
	if err != nil {
		return nil, err
	}
	if err = readLists(c, prev); err != nil {
		return nil, err
	}
	return c, nil
}
func body(c *config.Config) ([]byte, error) {
	b, err := json.Marshal(c)
	if err != nil || len(b) > config.MaxDocument {
		return nil, config.Fail("resource_limit", "$", "materialized configuration too large")
	}
	return b, nil
}

func Validate(raw []byte) Reply {
	c, err := candidate(raw)
	if err != nil {
		return Failure(err)
	}
	s, plan, err := prepare(c, nil, transport.Plain)
	if err != nil {
		return Failure(err)
	}
	defer s.release()
	if _, err = body(c); err != nil {
		return Failure(err)
	}
	return Reply{IPC: IPC, Result: "valid", Plan: &plan}
}

// New validates the last committed record before any listeners or OS resources
// are acquired. A pending revision needs an explicit restart confirmation.
func New(raw []byte, store Store, confirmPending bool) (*Engine, error) {
	return NewWithDial(raw, store, confirmPending, transport.Plain)
}
func NewWithDial(raw []byte, store Store, confirmPending bool, dial transport.DialFunc) (*Engine, error) {
	e := &Engine{store: store, started: time.Now().UTC().Format(time.RFC3339Nano), flows: map[*Lease]struct{}{}, direct: dial}
	j, err := store.Read()
	if err != nil {
		return nil, config.Fail("recovery_failed", "state", "cannot read committed state")
	}
	if len(j.Active) > 0 {
		raw = j.Active
	}
	if len(j.Pending) > 0 {
		pending, err := config.Parse(j.Pending)
		if err != nil {
			return nil, config.Fail("recovery_failed", "state", "invalid pending revision")
		}
		if confirmPending {
			raw = j.Pending
			var active struct {
				Revision string `json:"revision"`
			}
			if json.Unmarshal(j.Active, &active) != nil || !config.ID(active.Revision) {
				return nil, config.Fail("recovery_failed", "state", "invalid active revision")
			}
			j.Recent = remember(j.Recent, active.Revision)
			j.Previous = j.Active
			j.Pending = nil
			j.PendingRestart = nil
			e.needsCommit = true
		} else {
			e.pending = pending.Revision
			e.pendingRestart = j.PendingRestart
			e.pendingDigest = digestOf(pending)
		}
	} else if confirmPending {
		return nil, config.Invalid("state", "no pending revision")
	}
	c, err := candidate(raw)
	if err != nil {
		return nil, err
	}
	s, _, err := prepare(c, nil, e.direct)
	if err != nil {
		return nil, err
	}
	if len(j.Active) == 0 || e.needsCommit {
		j.Active, err = s.document(nil, false)
		if err != nil {
			s.release()
			return nil, err
		}
		e.needsCommit = true
	}
	if c.DNS != nil && c.DNS.FakePath != "" {
		e.fake, err = resolver.Open(c.DNS.FakePath)
		if err != nil {
			s.release()
			return nil, config.Fail("recovery_failed", "$.dns.fakePath", "cannot open FakeIP store")
		}
	}
	e.journal = j
	e.done = make(chan struct{})
	e.wake = make(chan struct{}, 1)
	e.current.Store(s)
	e.last = Reply{IPC: IPC, Result: "running"}
	return e, nil
}

func (e *Engine) CommitStart() error {
	if e.needsCommit {
		if err := e.store.Write(e.journal); err != nil {
			return config.Fail("commit_failed", "state", "cannot persist start")
		}
		e.needsCommit = false
	}
	e.start.Do(func() {
		e.record(e.current.Load(), "info", "Ядро готово к работе.")
		e.probes.Add(1)
		go e.schedule()
	})
	return nil
}
func (e *Engine) Config() *config.Config { return e.current.Load().cfg }
func (e *Engine) SetNetwork(n Network)   { e.network = n }
func (e *Engine) Reconcile() Reply {
	started := time.Now()
	e.writer.Lock()
	defer e.writer.Unlock()
	if e.network != nil {
		if err := e.network.Reconcile(e.Config()); err != nil {
			e.networkPending.Store(true)
			return e.Reject(err)
		}
	}
	e.live.Lock()
	defer e.live.Unlock()
	reply := Reply{Result: "reconciled", DurationUS: time.Since(started).Microseconds()}
	if e.networkPending.Swap(false) {
		e.operation++
		e.last = reply
		e.record(e.current.Load(), "info", "Применение сетевых правил завершено.")
	}
	return e.statusLocked(reply)
}
func (e *Engine) Close() {
	e.writer.Lock()
	defer e.writer.Unlock()
	e.live.Lock()
	if e.closed {
		e.live.Unlock()
		return
	}
	e.closed = true
	close(e.done)
	checking := e.checking
	var all []*Lease
	for f := range e.flows {
		all = append(all, f)
	}
	e.live.Unlock()
	checking.cancelUnless(nil)
	for _, f := range all {
		f.cancel()
	}
	e.current.Load().stopDNS()
	e.probes.Wait()
	e.current.Load().release()
	if e.fake != nil {
		e.fake.Close()
	}
}

func (e *Engine) statusLocked(r Reply) Reply {
	s := e.current.Load()
	r.IPC = IPC
	r.LogLevel = s.cfg.LogLevel
	r.NetworkPending = e.networkPending.Load()
	r.Operation = e.operation
	r.Active = s.cfg.Revision
	r.Generation = s.generation
	r.Pending = e.pending
	r.PendingRestart = slices.Clone(e.pendingRestart)
	r.Saved = r.Active
	if r.Pending != "" {
		r.Saved = r.Pending
	}
	r.PID = os.Getpid()
	r.Started = e.started
	r.TCP = e.tcp
	r.UDP = e.udp
	r.Old = 0
	r.Groups = make(map[string]*GroupStatus, len(s.selected))
	for id, v := range s.selected {
		r.Groups[id] = v.state.Load()
	}
	for f := range e.flows {
		if f.gen != s.generation {
			r.Old++
		}
	}
	return r
}

// SettledStatus is for reconciling a missing commit receipt. A fast status
// sample taken during preparation is not evidence that the commit failed.
func (e *Engine) SettledStatus(metrics bool) Reply {
	e.writer.Lock()
	defer e.writer.Unlock()
	return e.Status(metrics)
}
func (e *Engine) Status(metrics bool) Reply {
	e.live.Lock()
	r := e.statusLocked(e.last)
	if metrics {
		old := map[uint64]bool{}
		held := map[*resource]bool{}
		for f := range e.flows {
			if f.gen != r.Generation {
				old[f.gen] = true
			}
			if e.current.Load().nodes[f.node.Spec.ID] != f.node {
				held[f.node] = true
			}
		}
		r.Memory = &Metrics{ProbeTimers: e.probeTimers.Load(), OldGenerations: len(old), HeldOutbounds: len(held)}
	}
	e.live.Unlock()
	if metrics {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		r.Memory.Heap, r.Memory.Total, r.Memory.Mallocs = m.HeapAlloc, m.TotalAlloc, m.Mallocs
		r.Memory.GC, r.Memory.Pause, r.Memory.Goroutines = m.NumGC, m.PauseTotalNs, runtime.NumGoroutine()
	}
	return r
}
func (e *Engine) Reject(err error) Reply {
	e.live.Lock()
	defer e.live.Unlock()
	e.last = Failure(err)
	e.operation++
	e.changeEvent(e.last)
	return e.statusLocked(e.last)
}

func (e *Engine) Change(op string, raw []byte, base, revision string) (r Reply) {
	start := time.Now()
	dry := op == "plan" || op == "plan-rollback"
	rollback := op == "rollback" || op == "plan-rollback"
	e.writer.Lock()
	defer e.writer.Unlock()
	defer func() {
		r.DurationUS = time.Since(start).Microseconds()
		e.live.Lock()
		if !dry {
			e.last = r
			e.operation++
			e.changeEvent(r)
		}
		r = e.statusLocked(r)
		e.live.Unlock()
	}()
	if e.closed {
		return Failure(config.Fail("stopped", "$", "engine is stopping"))
	}
	if !dry && e.networkPending.Load() {
		return Failure(config.Fail("network_pending", "$.tun", "reconcile the active policy before applying more changes"))
	}
	prev := e.current.Load()
	if op == "discard" {
		if base == prev.cfg.Revision && e.pending == "" && revision != "" && e.journal.Discarded == revision {
			return Reply{Result: "noop"}
		}
		if base != prev.cfg.Revision || revision == "" || e.pending != revision {
			return Failure(config.Fail("conflict", "$.revision", "pending revision changed"))
		}
		j := e.journal
		j.Pending = nil
		j.PendingRestart = nil
		j.Discarded = revision
		j.RollbackBase = ""
		j.Recent = remember(j.Recent, revision)
		if err := e.store.Write(j); err != nil {
			return Failure(config.Fail("commit_failed", "state", "cannot discard pending revision"))
		}
		e.journal = j
		e.live.Lock()
		e.pending = ""
		e.pendingRestart = nil
		e.pendingDigest = [32]byte{}
		e.live.Unlock()
		return Reply{Result: "discarded"}
	}
	if rollback {
		if revision == prev.cfg.Revision && base != "" && base == e.journal.RollbackBase && e.pending == "" {
			return Reply{Result: "noop"}
		}
		if !config.ID(revision) || revision == prev.cfg.Revision {
			return Failure(config.Invalid("$.revision", "new rollback revision required"))
		}
		if len(e.journal.Previous) == 0 {
			return Failure(config.Fail("no_previous", "state", "no previous revision"))
		}
		raw = e.journal.Previous
	}
	c, err := candidateWithPrevious(raw, prev)
	if err != nil {
		return Failure(err)
	}
	if rollback {
		c.Base = base
		c.Revision = revision
		c.Revoke = nil
	}
	if base != "" && c.Base != "" && c.Base != base {
		return Failure(config.Invalid("$.base", "inconsistent base"))
	}
	if base == "" {
		base = c.Base
	}
	conflict := func() Reply {
		return Failure(config.Fail("conflict", "$.base", "active revision changed or duplicate ID"))
	}
	expected := prev.cfg.Revision
	if e.pending != "" {
		expected = e.pending
	}
	if base != expected && c.Revision != prev.cfg.Revision && c.Revision != e.pending {
		return conflict()
	}
	// Only old detached pools are missing from prev.footprint. This bounded
	// scan copies pointers; no network operation or index build occurs under live.
	retained := map[*resource]bool{}
	e.live.Lock()
	for f := range e.flows {
		if prev.nodes[f.node.Spec.ID] != f.node {
			retained[f.node] = true
		}
	}
	e.live.Unlock()
	next, plan, err := prepareRetained(c, prev, e.direct, retained)
	if err != nil {
		return Failure(err)
	}
	published := false
	defer func() {
		if !published {
			next.release()
		}
	}()
	if next.digest == prev.digest {
		if e.pending != "" && c.Revision == e.pending {
			return conflict()
		}
		return Reply{Result: "noop"}
	}
	if c.Revision == prev.cfg.Revision || slices.Contains(e.journal.Recent, c.Revision) {
		return conflict()
	}
	if e.pending != "" && next.digest == e.pendingDigest {
		if c.Revision == e.pending && !dry {
			return Reply{Result: "restart_required", Plan: &plan}
		}
		return Reply{Result: "noop", Plan: &plan}
	}
	if c.Revision == e.pending {
		return conflict()
	}
	data, err := next.document(prev, dry)
	if err != nil {
		return Failure(err)
	}
	if dry {
		return Reply{Result: "planned", Plan: &plan}
	}
	j := e.journal
	j.Discarded, j.RollbackBase = "", ""
	if rollback {
		j.RollbackBase = base
	}
	if e.pending != "" {
		j.Recent = remember(j.Recent, e.pending)
	}
	if len(plan.Restart) > 0 {
		j.Pending = data
		j.PendingRestart = slices.Clone(plan.Restart)
	} else {
		j.PendingRestart = nil
		j.Recent = remember(j.Recent, prev.cfg.Revision)
		j.Active, j.Previous, j.Pending = data, j.Active, nil
	}
	var publish, restore func() error
	if len(plan.Restart) == 0 && e.network != nil {
		publish, restore, err = e.network.Stage(prev.cfg, c)
		if err != nil {
			return Failure(err)
		}
	}
	// All fallible preparation precedes the durable commit. Recovery finishes a
	// committed publication if the process dies immediately before Store().
	if err = e.store.Write(j); err != nil {
		if restore != nil && restore() != nil {
			e.networkPending.Store(true)
			return Failure(config.Fail("network_pending", "$.tun", "previous policy requires reconciliation"))
		}
		return Failure(config.Fail("commit_failed", "state", "commit failed, current revision unchanged"))
	}
	e.journal = j
	if len(plan.Restart) > 0 {
		e.live.Lock()
		e.pending = c.Revision
		e.pendingRestart = j.PendingRestart
		e.pendingDigest = next.digest
		e.live.Unlock()
		return Reply{Result: "restart_required", Plan: &plan}
	}
	e.live.Lock()
	e.pending = ""
	e.pendingRestart = nil
	e.pendingDigest = [32]byte{}
	e.networkPending.Store(publish != nil)
	e.current.Store(next)
	checking := e.checking
	published = true
	var old []*Lease
	// Only a disabled or revoked node or an immediate block can end an
	// existing lease. Ordinary routing changes apply to new flows only.
	if next.checkFlows {
		for f := range e.flows {
			old = append(old, f)
		}
	}
	e.live.Unlock()
	checking.cancelUnless(next)
	for _, f := range old {
		id := f.node.Spec.ID
		n := next.nodes[id]
		if slices.Contains(c.Revoke, id) || n != nil && n.Spec.Disabled {
			f.cancel()
			continue
		}
		if next.route(f.network, f.dst, f.process, false).immediate {
			f.cancel()
		}
	}
	prev.release()
	select {
	case e.wake <- struct{}{}:
	default:
	}
	if publish != nil {
		if publish() != nil {
			return Failure(config.Fail("network_pending", "$.tun", "revision committed, protected traffic held until reconcile"))
		}
		e.networkPending.Store(false)
	}
	return Reply{Result: "applied", Plan: &plan}
}

// Reject accidental reuse of recently retired IDs across crashes. Writers
// still generate a unique ID for every distinct save, including rollback.
func remember(recent []string, id string) []string {
	const keep = 32
	if len(recent) >= keep {
		recent = recent[len(recent)-keep+1:]
	}
	return append(slices.Clone(recent), id)
}

// A lease owns just one outbound reference. It never pins a routing snapshot.
type Lease struct {
	Context context.Context
	cancel  context.CancelFunc
	engine  *Engine
	gen     uint64
	node    *resource
	dial    transport.DialFunc
	network string
	process string
	dst     M.Socksaddr
	Idle    time.Duration
	once    sync.Once
}

func (f *Lease) Dial() (netConn net.Conn, err error) {
	ctx, cancel := context.WithTimeout(f.Context, transport.Timeout)
	defer cancel()
	return f.dial(ctx, f.network, f.dst)
}
func (f *Lease) Release() {
	f.once.Do(func() {
		f.cancel()
		e := f.engine
		e.live.Lock()
		delete(e.flows, f)
		if f.network == "udp" {
			e.udp--
		} else {
			e.tcp--
		}
		e.live.Unlock()
		f.node.release()
	})
}
func (e *Engine) Acquire(ctx context.Context, network string, dst M.Socksaddr) (*Lease, error) {
	dst = dst.Unwrap()
	if e.fake != nil && resolver.InRange(dst.Addr) {
		name, ok := e.fake.Lookup(dst.Addr)
		if !ok {
			return nil, transport.ErrDenied
		}
		dst = M.Socksaddr{Fqdn: name, Port: dst.Port}
	}
	dst.Fqdn = config.Domain(dst.Fqdn)
	if dst.Port == 0 || !dst.IsValid() || dst.IsDomain() && !config.ValidDomain(dst.Fqdn) {
		return nil, transport.ErrDenied
	}
	for {
		s := e.current.Load()
		var process string
		if s.apps {
			process = owner.From(ctx)
		}
		n := s.route(network, dst, process, false).out
		if n == nil || n.Spec.Disabled {
			e.record(s, "debug", "Соединение запрещено правилом или узел отключён.")
			return nil, transport.ErrDenied
		}
		e.live.Lock()
		if e.current.Load() != s {
			e.live.Unlock()
			continue
		}
		limits := s.cfg.Limits
		if e.closed || network == "udp" && e.udp >= limits.UDP || network == "tcp" && e.tcp >= limits.TCP {
			e.live.Unlock()
			e.record(s, "warn", "Новые соединения временно не принимаются.")
			return nil, config.Fail("resource_limit", "flows", "flow limit reached")
		}
		child, cancel := context.WithCancel(ctx)
		f := &Lease{Context: child, cancel: cancel, engine: e, gen: s.generation, node: n, dial: s.dataDialer(n), network: network, process: process, dst: dst, Idle: time.Duration(limits.UDPIdle) * time.Second}
		if network == "udp" {
			e.udp++
			if dst.Port == 53 {
				f.Idle = 10 * time.Second
			}
		} else {
			e.tcp++
		}
		n.refs.Add(1)
		e.flows[f] = struct{}{}
		e.live.Unlock()
		if network == "udp" {
			e.record(s, "debug", "Выбран маршрут UDP.")
		} else {
			e.record(s, "debug", "Выбран маршрут TCP.")
		}
		return f, nil
	}
}
