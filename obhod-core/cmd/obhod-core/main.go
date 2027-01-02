// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/budget"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/control"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/device"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/owner"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/proxy"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/router"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/systemproxy"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
)

func main() { budget.Tune(); os.Exit(execute(os.Args[1:])) }
func emit(v any) int {
	if json.NewEncoder(os.Stdout).Encode(v) != nil {
		return 1
	}
	if r, ok := v.(core.Reply); ok {
		if r.Error != nil && r.Result == "error" {
			switch r.Error.Code {
			case "conflict":
				return 3
			case "unavailable":
				return 4
			default:
				return 2
			}
		}
		if r.Result == "restart_required" {
			return 5
		}
	}
	return 0
}
func fail(err error) int { return emit(core.Failure(err)) }

func execute(args []string) int {
	if len(args) == 0 {
		return fail(config.Invalid("command", "command required"))
	}
	cmd := args[0]
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	file := f.String("config", "-", "configuration path or -")
	action := f.String("action", "", "platform operation")
	port := f.Int("port", 0, "local proxy port")
	state := f.String("state", "", "journal path")
	endpoint := f.String("ipc", control.Default, "local socket or pipe")
	base := f.String("base", "", "expected active revision")
	rev := f.String("revision", "", "rollback revision")
	watch := f.Bool("watch", false, "watch committed file")
	confirm := f.Bool("confirm-pending", false, "activate staged revision during startup")
	metrics := f.Bool("metrics", false, "include Go metrics in status")
	managed := f.Bool("managed", false, "coordinated client transaction")
	settled := f.Bool("settled", false, "wait for a pending write before sampling status")
	events := f.Bool("events", false, "include bounded activity log in status")
	parent := f.Int("parent", 0, "stop when the owning Windows process exits")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 {
		return fail(config.Invalid("arguments", "invalid arguments"))
	}
	switch cmd {
	case "system-proxy":
		if err := systemproxy.Run(*action, *state, *port); err != nil {
			return fail(err)
		}
		return emit(core.Reply{IPC: core.IPC, Result: "ok"})
	case "router":
		r := router.Run(*action, *file)
		if r.Result == "restart_required" {
			json.NewEncoder(os.Stdout).Encode(r)
			return 0
		}
		return emit(r)
	case "version", "capabilities":
		info := map[string]any{
			"name": "obhod-core", "version": core.Version, "build": core.BuildID,
			"ipc": core.IPC, "schema": config.Schema, "go": runtime.Version(),
			"os": runtime.GOOS, "arch": runtime.GOARCH,
		}
		if cmd == "capabilities" {
			outbounds := []string{"direct", "block", "socks5", "http", "https", "vless", "trojan", "shadowsocks", "anytls"}
			if transport.QUIC {
				outbounds = append(outbounds, "hysteria2", "tuic")
			}
			if transport.WireGuard {
				outbounds = append(outbounds, "wireguard")
			}
			if transport.AWG {
				outbounds = append(outbounds, "awg")
			}
			info["outbounds"] = outbounds
			info["quic"] = transport.QUIC
			info["shadowsocksMethods"] = transport.ShadowsocksMethods
			info["transports"] = []string{"tcp", "ws", "http", "grpc"}
			info["inbounds"] = []string{"socks5", "http", "tun"}
			info["gvisor"] = device.WithGVisor
			info["utls"] = transport.UTLS
			info["reality"] = transport.UTLS
			info["processPath"] = owner.Available()
			info["systemProxy"] = systemproxy.Available
			info["listFormats"] = []string{"source", "binary"}
			info["live"] = []string{"nodes", "rules", "groups", "lists", "limits", "logLevel", "dns.upstreams", "dns.ttl", "dns.cache"}
		}
		return emit(info)
	case "state":
		j, err := (persist.File{Path: *state}).Read()
		if err != nil || *state == "" {
			return fail(config.Fail("recovery_failed", "state", "cannot read state"))
		}
		r := core.Reply{IPC: core.IPC, Result: "state"}
		for _, v := range []struct {
			raw []byte
			id  *string
		}{{j.Active, &r.Active}, {j.Pending, &r.Pending}} {
			if len(v.raw) == 0 {
				continue
			}
			var item struct {
				ID string `json:"revision"`
			}
			if json.Unmarshal(v.raw, &item) != nil || !config.ID(item.ID) {
				return fail(config.Fail("recovery_failed", "state", "invalid state"))
			}
			*v.id = item.ID
		}
		return emit(r)
	case "run", "validate", "plan", "apply", "reload", "status", "clear-logs", "rollback", "plan-rollback", "discard", "stop", "probe", "reconcile":
	default:
		return fail(config.Invalid("command", "unknown command"))
	}
	req := control.Request{IPC: core.IPC, Command: cmd, Base: *base, Revision: *rev, Metrics: *metrics, Events: *events, Managed: *managed}
	req.Settled = *settled
	if cmd == "run" || cmd == "validate" || cmd == "apply" || cmd == "plan" || cmd == "probe" {
		var err error
		if *file == "-" {
			req.Config, err = config.Read(os.Stdin, config.MaxDocument)
		} else {
			req.Config, err = config.ReadFile(*file, config.MaxDocument)
		}
		if err != nil && cmd == "run" && *state != "" {
			// A missing committed pathname after a power cut must not hide a
			// complete journal. NewWithDial still validates that journal.
			if st, e := os.Stat(*state); e == nil && st.Mode().IsRegular() {
				err = nil
				req.Config = nil
			}
		}
		if err != nil {
			return fail(err)
		}
		if cmd == "probe" {
			var doc config.ProfileDocument
			if err := config.Decode(req.Config, &doc); err != nil {
				return fail(err)
			}
			return emit(core.TestNode(req.Config, doc.Profile.Routing.TestURL))
		}
		if cmd == "validate" {
			return emit(core.Validate(req.Config))
		}
		if cmd == "run" {
			if *watch && *file == "-" {
				return fail(config.Invalid("watch", "committed file required"))
			}
			if *watch && *managed {
				return fail(config.Invalid("watch", "profile-managed mode uses client refresh"))
			}
			return run(req.Config, *endpoint, *file, *state, *watch, *confirm, *parent, *managed)
		}
		if !json.Valid(req.Config) {
			return fail(config.Invalid("$", "invalid JSON"))
		}
	}
	r := control.Call(*endpoint, req)
	if cmd == "status" || cmd == "stop" {
		if r.PID > 0 {
			json.NewEncoder(os.Stdout).Encode(r)
			return 0
		}
	}
	return emit(r)
}
func run(raw []byte, endpoint, file, state string, watch, confirm bool, parent int, managed bool) int {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if parent != 0 && !watchParent(ctx, cancel, parent) {
		return fail(config.Invalid("parent", "cannot monitor parent process"))
	}
	ipc, err := control.Listen(endpoint)
	if err != nil {
		return fail(config.Fail("ipc_busy", "ipc", "cannot acquire private IPC endpoint"))
	}
	defer ipc.Close()
	driver := new(device.Driver)
	driver.Runtime = filepath.Dir(endpoint)
	store, err := (persist.File{Path: state}).Writer()
	if err != nil {
		return fail(config.Fail("commit_failed", "state", "cannot acquire journal writer"))
	}
	defer store.Close()
	e, err := core.NewWithDial(raw, store, confirm, driver.Dial)
	if err != nil {
		return fail(err)
	}
	defer e.Close()
	l, err := net.Listen("tcp", e.Config().Listen)
	if err != nil {
		return fail(config.Fail("listen_failed", "$.listen", "cannot bind proxy listener"))
	}
	defer l.Close()
	var dns *proxy.Stub
	if opts := e.Config().DNS; opts != nil && opts.Listen != "" {
		dns, err = proxy.ListenDNS(e)
		if err != nil {
			return fail(err)
		}
		defer dns.Close()
	}
	if e.Config().Tun != nil {
		if err := driver.Start(ctx, e); err != nil {
			return fail(err)
		}
		defer driver.Close()
	}
	if err = e.CommitStart(); err != nil {
		return fail(err)
	}
	ui := &control.Server{Engine: e, Source: file, Stop: cancel, Managed: managed}
	var wg sync.WaitGroup
	if dns != nil {
		wg.Go(func() { dns.Serve(ctx); cancel() })
	}
	wg.Go(func() { ui.Serve(ctx, ipc); cancel() })
	wg.Go(func() { (&proxy.Mixed{Engine: e}).Serve(ctx, l); cancel() })
	if watch {
		wg.Go(func() { ui.Watch(ctx, raw) })
	}
	started := e.Status(false)
	started.Managed = managed
	emit(started)
	<-ctx.Done()
	wg.Wait()
	return 0
}
