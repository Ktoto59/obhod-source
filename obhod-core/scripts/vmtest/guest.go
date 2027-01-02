//go:build native_vm && linux && (amd64 || arm64 || mipsle)

// SPDX-License-Identifier: Apache-2.0
// Test-only serial bridge on an unconnected, disposable OpenWrt guest.
// No socket listener or interactive shell. Only the test RPCs are accepted.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type request struct {
	Method string          `json:"method"`
	Data   json.RawMessage `json:"data"`
}
type response struct {
	Result string `json:"result"`
	Error  string `json:"error,omitempty"`
}

func execute(data []byte, command string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	p := exec.CommandContext(ctx, command, args...)
	p.Stdin = bytes.NewReader(data)
	p.Stderr = os.Stderr
	out, err := p.Output()
	return string(out), err
}

const base = "/usr/libexec/obhod/"
const run = "/var/run/obhod/"
const tunIndex = "/sys/class/net/obhod-tun/ifindex"

// Simulate a boot-time procd race. This guest has one synthetic instance.
// An earlier invocation of dnsmasq reads a different loopback-only server.
// The generated file is then replaced while the old jail is still mounted.
// Leave the persistent UCI data and its production recovery journal alone.
const staleDNS = `
set -eu
test -z "$(uci -q changes dhcp)"
set -- /var/etc/dnsmasq.conf.cfg*
[ "$#" -eq 1 ]
file=$1
grep -qxF 'server=127.0.0.1#1053' "$file"
grep -qxF no-resolv "$file"
cp "$file" /var/etc/lab-expected
trap 'uci revert dhcp' EXIT
uci delete dhcp.@dnsmasq[0].server
uci add_list dhcp.@dnsmasq[0].server=127.0.0.1#11053
/etc/init.d/dnsmasq restart >/dev/null
for i in $(seq 1 15); do
 for daemon in $(pidof dnsmasq); do
  [ "$(readlink "/proc/$daemon/exe")" = /usr/sbin/dnsmasq ] || continue
  view="/proc/$daemon/root$file"
  grep -qxF 'server=127.0.0.1#11053' "$view" || continue
  uci revert dhcp
  trap - EXIT
  mv /var/etc/lab-expected "$file"
  grep -qxF 'server=127.0.0.1#1053' "$file"
  grep -qxF 'server=127.0.0.1#11053' "$view"
  echo "$daemon"
  exit 0
 done
 sleep 1
done
exit 1`

// fw4 may still be finishing a real network event. Start the simulated
// contention only once that writer has left. Never remove its lock file.
func holdFirewall() (*os.File, error) {
	file, err := os.OpenFile("/var/run/fw4.lock", os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return file, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) || time.Now().After(deadline) {
			file.Close()
			return nil, fmt.Errorf("could not start fw4 contention test: %w", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Model an unrelated, live settings writer. Use the production coordinator
// and the guest PID so its automatic recovery cannot reap this lease.
func holdOperation() (func() error, error) {
	pid := fmt.Sprint(os.Getpid())
	deadline := time.Now().Add(15 * time.Second)
	for {
		token, err := execute(nil, "ucode", base+"operation.uc", "acquire", "apply", "", pid)
		if err == nil {
			token = strings.TrimSpace(token)
			return func() error {
				if token == "" {
					return nil
				}
				_, err := execute(nil, "ucode", base+"operation.uc", "release", "apply", token, pid)
				if err == nil {
					token = ""
				}
				return err
			}, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.New("could not start operation contention test")
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func queuedEvents() (int, error) {
	log, err := execute(nil, "logread", "-e", "Native recovery queued")
	return strings.Count(log, "Native recovery queued"), err
}

// Record transitions during the final legacy start on slow single-CPU
// guests without spawning extra processes or recording configuration.
func legacyTimeline() {
	out, err := os.Create("/tmp/lab-legacy-stages")
	if err != nil {
		return
	}
	defer out.Close()
	start := time.Now()
	exists := func(path string) bool { _, err := os.Stat(path); return err == nil }
	prev := ""
	for time.Since(start) < 4*time.Minute {
		sockets, _ := os.ReadFile("/proc/net/tcp")
		listeners := map[string]bool{}
		for _, line := range strings.Split(string(sockets), "\n") {
			cols := strings.Fields(line)
			if len(cols) > 4 && cols[3] == "0A" {
				listeners[cols[1]] = true
			}
		}
		step := fmt.Sprintf("worker=%t backup=%t pipe=%t bootstrap=%t dns=%t ready=%t error=%t",
			exists(run+"run-pid"), exists("/etc/obhod/dns-backup.json"), exists(run+"log.pipe"),
			listeners["0100007F:0483"], listeners["0100007F:041D"], exists(run+"ready"), exists(run+"error"))
		if step != prev {
			fmt.Fprintf(out, "%dms %s\n", time.Since(start).Milliseconds(), step)
			prev = step
		}
		time.Sleep(time.Second)
	}
}

// A direct firewall restart does not imply an Obhod reload. Require the
// worker to reattach its exact hooks even if another client owns the lease.
func firewallOnly(data json.RawMessage) (string, error) {
	var op string
	if json.Unmarshal(data, &op) != nil || op != "restart" && op != "reload" {
		return "", errors.New("test requires a firewall operation")
	}
	table, err := execute(nil, "nft", "-t", "list", "table", "inet", "obhod_native")
	if err != nil {
		return "", errors.New("cannot identify Native table")
	}
	var owner string
	for _, word := range strings.Fields(table) {
		if strings.HasPrefix(word, "owner_") {
			owner = word
			break
		}
	}
	if owner == "" {
		return "", errors.New("no owner marker")
	}
	hooks := func() bool {
		rules, err := execute(nil, "nft", "list", "table", "inet", "fw4")
		return err == nil && strings.Count(rules, fmt.Sprintf("comment %q", owner)) == 3
	}
	if !hooks() {
		return "", errors.New("missing Native hooks before firewall restart")
	}
	index, err := os.ReadFile(tunIndex)
	if err != nil {
		return "", err
	}
	tag := strings.TrimSpace(string(index))
	state, err := os.ReadFile(run + "fw4-native.nft")
	runtimeHooks := err == nil && bytes.HasPrefix(state, []byte("# "+owner+"\n")) &&
		bytes.Count(state, []byte("meta iif "+tag+" iifname \"obhod-tun\"")) == 2 &&
		bytes.Count(state, []byte("meta oif "+tag+" oifname \"obhod-tun\"")) == 1
	release := func() error { return nil }
	if op == "reload" {
		release, err = holdOperation()
		if err != nil {
			return "", err
		}
		defer release()
	}
	if _, err = execute(nil, "/etc/init.d/firewall", op); err != nil {
		return "", errors.New("firewall " + op + " failed")
	}
	start := time.Now()
	first := hooks()
	for ready := first; !ready; ready = hooks() {
		if time.Since(start) > 20*time.Second {
			return "", errors.New("Native hooks missing after standalone firewall " + op)
		}
		time.Sleep(350 * time.Millisecond)
	}
	elapsed := time.Since(start).Milliseconds()
	if err := release(); err != nil {
		return "", err
	}
	return fmt.Sprintf(`{"recoveryMs":%d,"firstRead":%t,"runtimeHooks":%t}`, elapsed, first, runtimeHooks), nil
}

// This observer runs only in the disposable guest. Keep a timeline of
// ownership changes for a single stop without another ubus call in flight.
func stopTimeline(origin time.Time, done <-chan struct{}, result chan<- []map[string]any) {
	paths := []string{"ready", "run-pid", "native.sock", "network-obhod-tun.json", "fw4-native.nft",
		"dns-watch", tunIndex, "/etc/obhod/dns-backup.json", "/etc/config/dhcp", "/etc/config/obhod",
		"/var/lock/obhod-apply.lock", "/var/lock/obhod-job.lock"}
	result <- observeStop(origin, done, paths, tunIndex)
}

func observeStop(origin time.Time, done <-chan struct{}, paths []string, index string) []map[string]any {
	var events []map[string]any
	previous := make(map[string]os.FileInfo)
	started := false
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		sample := map[string]any{}
		for _, name := range paths {
			path := name
			if !filepath.IsAbs(name) {
				path = run + name
			}
			info, err := os.Stat(path)
			if err != nil && !os.IsNotExist(err) {
				sample[name] = "unreadable"
				continue
			}
			old := previous[name]
			if !started || (old == nil) != (info == nil) || old != nil && (!os.SameFile(old, info) || !old.ModTime().Equal(info.ModTime())) {
				sample[name] = info != nil
				if info != nil && (name == "run-pid" || name == index) {
					if data, err := os.ReadFile(path); err == nil {
						sample[name] = strings.TrimSpace(string(data))
					}
				}
			}
			previous[name] = info
		}
		started = true
		if len(sample) > 0 {
			sample["atMs"] = time.Since(origin).Milliseconds()
			events = append(events, sample)
		}
		select {
		case <-done:
			// The TUN can disappear after the last tick and before ubus
			// returns. Always read once on completion, without a grace
			// period or another stop. Preserve errors as failed evidence.
			var value any
			data, err := os.ReadFile(index)
			switch {
			case err == nil:
				value = strings.TrimSpace(string(data))
			case os.IsNotExist(err):
				value = false
			default:
				value = "unreadable"
			}
			return append(events, map[string]any{
				"atMs": time.Since(origin).Milliseconds(), "atReturn": true, index: value,
			})
		case <-tick.C:
		}
	}
}

// The optional contention experiment uses a different, explicitly labelled
// guest agent (-ldflags '-X main.stopPressure=one'). Load only the disposable
// guest CPU, never a competing emulator on the host.
var stopPressure string

// Exercise three orderings of the *single* synchronous ubus stop. The
// controller still checks the receipt, actual process exit, DNS and ownership
// separately, even on rpcd timeout. Never retry a stop that lost its reply.
func crashAndStop(pid int, order string) (string, error) {
	old, err := os.ReadFile(tunIndex)
	if err != nil {
		return "", err
	}
	var lock *os.File
	if order == "stopRespawn" {
		lock, err = holdFirewall()
		if err != nil {
			return "", err
		}
		defer lock.Close()
	}
	start := time.Now()
	if err := unix.Kill(pid, unix.SIGKILL); err != nil {
		return "", err
	}
	switch order {
	case "crashStop":
		for {
			if _, err := os.Stat(run + "ready"); os.IsNotExist(err) {
				break
			}
			if time.Since(start) > 2*time.Second {
				return "", errors.New("worker did not withdraw readiness")
			}
			time.Sleep(10 * time.Millisecond)
		}
	case "stopRespawn":
		for {
			next, err := os.ReadFile(tunIndex)
			if err == nil && !bytes.Equal(old, next) {
				if _, err := os.Stat(run + "ready"); !os.IsNotExist(err) {
					return "", errors.New("replacement reported ready before fw4")
				}
				break
			}
			if time.Since(start) > 35*time.Second {
				return "", errors.New("no replacement TUN")
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err := lock.Close(); err != nil {
			return "", err
		}
	}
	if _, err := os.Stat(run + "network-obhod-tun.json"); err != nil {
		return "", err
	}
	var peer *exec.Cmd
	if stopPressure == "one" {
		ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
		defer cancel()
		peer = exec.CommandContext(ctx, "sha256sum", "/dev/zero")
		if err := peer.Start(); err != nil {
			return "", err
		}
	}
	begin := time.Now()
	done := make(chan struct{})
	timeline := make(chan []map[string]any)
	go stopTimeline(start, done, timeline)
	out, err := execute(nil, "ubus", "-t", "45", "call", "obhod", "stop")
	duration := time.Since(begin)
	close(done)
	events := <-timeline
	var pressureCPUUs int64
	if peer != nil {
		stopErr := peer.Process.Kill()
		_ = peer.Wait()
		if stopErr != nil || peer.ProcessState == nil || peer.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			return "", errors.New("stop pressure process ended early")
		}
		pressureCPUUs = (peer.ProcessState.UserTime() + peer.ProcessState.SystemTime()).Microseconds()
		if pressureCPUUs == 0 {
			return "", errors.New("no observed pressure during stop")
		}
	}
	code := 0
	var failed *exec.ExitError
	if errors.As(err, &failed) {
		code = failed.ExitCode()
	} else if err != nil {
		return "", err
	}
	var receipt struct {
		OK bool `json:"ok"`
	}
	valid := json.Unmarshal([]byte(out), &receipt) == nil
	raw, err := json.Marshal(map[string]any{
		"order": order, "code": code, "valid": valid, "ok": valid && receipt.OK && code == 0,
		"stopPressure": stopPressure, "pressureCPUUs": pressureCPUUs,
		"killToCallMs": begin.Sub(start).Milliseconds(), "durationMs": duration.Milliseconds(), "timeline": events,
	})
	return string(raw), err
}

// Keep the fw4 writer lock through a respawn. Wait for a different tunnel
// before starting the clock, so a slow procd cannot make this a false pass.
func crashDuringFirewall(pid int) (string, error) {
	file, err := holdFirewall()
	if err != nil {
		return "", err
	}
	defer file.Close()
	old, err := os.ReadFile(tunIndex)
	if err != nil {
		return "", err
	}
	if err := unix.Kill(pid, unix.SIGKILL); err != nil {
		return "", err
	}
	deadline := time.Now().Add(35 * time.Second)
	for time.Now().Before(deadline) {
		current, err := os.ReadFile(tunIndex)
		if err != nil || bytes.Equal(current, old) {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		time.Sleep(5 * time.Second)
		if _, err := os.Stat(run + "ready"); !os.IsNotExist(err) {
			return "", errors.New("Native declared ready under fw4 lock")
		}
		if observed, err := os.ReadFile(tunIndex); err != nil || !bytes.Equal(current, observed) {
			return "", errors.New("respawn lost its TUN during fw4 lock")
		}
		return strings.TrimSpace(string(current)), nil
	}
	return "", errors.New("no new TUN during recovery")
}

func handle(r request) (string, error) {
	switch r.Method {
	case "monotonic":
		// Reference only, outside the workload. Timeouts and application
		// measurements use the guest clock, which can drift under TCG.
		var now unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &now); err != nil {
			return "", err
		}
		return fmt.Sprint(now.Nano() / 1000), nil
	case "packageA", "packageB":
		// Only the upgrade fixture has this script, on a disposable disk.
		return execute(nil, "/root/lab/transition", r.Method)
	case "capabilities":
		return execute(nil, exe, "capabilities")
	case "protocol":
		return exchange(r.Data)
	case "status", "service", "diagnose", "diagnostics", "interfaces", "coreVersions", "coreSizes", "logs", "clearLogs", "upload", "apply", "subscription", "start", "stop":
		if len(r.Data) == 0 || string(r.Data) == "null" || string(r.Data) == "{}" {
			return execute(nil, "ubus", "-t", "55", "call", "obhod", r.Method)
		}
		return execute(r.Data, "/usr/libexec/rpcd/obhod", "call", r.Method)
	case "read":
		var name string
		if json.Unmarshal(r.Data, &name) != nil || (name != "/etc/obhod/settings.json" && name != "/etc/obhod/defaults.json") {
			return "", errors.New("unknown path")
		}
		if b, err := os.ReadFile(name); err == nil {
			return string(b), nil
		}
		return "", nil
	case "rawConflict":
		out, err := execute(nil, "/usr/bin/obhod-core", "reload")
		var status *exec.ExitError
		if !errors.As(err, &status) || status.ExitCode() != 3 {
			return "", errors.New("raw reload did not return conflict")
		}
		return out, nil
	case "retired":
		for _, glob := range []string{"/etc/obhod/native-*.state", "/etc/obhod/native-previous.json", "/etc/obhod/native-confirmed.json", "/etc/obhod/native-intent.json"} {
			if files, err := filepath.Glob(glob); err != nil || len(files) != 0 {
				return "", errors.New("obsolete native journal")
			}
		}
		return "true", nil
	case "state":
		path, err := os.ReadFile(run + "native.state")
		if err != nil || !strings.HasPrefix(string(path), "/etc/obhod/") {
			return "", errors.New("state missing")
		}
		result := map[string]int64{}
		for _, file := range []string{"/etc/obhod/settings.json", strings.TrimSpace(string(path))} {
			info, err := os.Stat(file)
			if err != nil {
				return "", err
			}
			result[filepath.Base(file)] = info.ModTime().UnixNano()
		}
		data, _ := json.Marshal(result)
		return string(data), nil
	case "feed":
		if err := os.WriteFile(run+"subscription-next", []byte("0\n"), 0600); err != nil {
			return "", err
		}
		fallthrough
	case "tick":
		return execute(nil, base+"subscription-refresh", "tick")
	case "list", "expire":
		paths, err := filepath.Glob(run + "native-lists/*.json")
		if err != nil || len(paths) != 1 {
			return "", errors.New("list missing")
		}
		if r.Method == "expire" {
			then := time.Unix(1, 0)
			if err := os.Chtimes(paths[0], then, then); err != nil {
				return "", err
			}
			return execute(nil, base+"subscription-refresh", "tick")
		}
		buf, err := os.ReadFile(paths[0])
		return string(buf), err
	case "crash", "crashStop", "stopImmediate", "stopRespawn":
		var pid int
		if json.Unmarshal(r.Data, &pid) != nil || pid < 2 {
			return "", errors.New("test PID required")
		}
		path, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil || path != "/usr/bin/obhod-core" {
			return "", errors.New("not the test child")
		}
		if r.Method == "crash" {
			return crashDuringFirewall(pid)
		}
		return crashAndStop(pid, r.Method)
	case "ifindex":
		b, err := os.ReadFile(tunIndex)
		return string(b), err
	case "dns":
		return execute(nil, "uci", "-q", "show", "dhcp")
	case "services":
		return execute(nil, "ubus", "list")
	case "release":
		return execute(nil, "cat", "/etc/openwrt_release")
	case "router":
		return execute(nil, "uclient-fetch", "-T", "12", "-O", "-", "http://198.51.100.77:8443/")
	case "staleDNS":
		return execute(nil, "/bin/sh", "-c", staleDNS)
	case "dnsPID":
		return execute(nil, "/bin/sh", "-c", `
			for pid in $(pidof dnsmasq); do
				[ "$(readlink "/proc/$pid/exe")" = /usr/sbin/dnsmasq ] || continue
				grep -qxF 'server=127.0.0.1#1053' /proc/$pid/root/var/etc/dnsmasq.conf.cfg* || exit 1
				echo "$pid"
				exit 0
			done
			exit 1`)
	case "counters":
		return execute(nil, "/bin/sh", "-c", `
			uci -q show dhcp | grep -E 'server=|noresolv=|cachesize='
			grep -Eh '^(server=|no-resolv|local-service|cache-size=)' /var/etc/dnsmasq.conf.*
			logread | grep 'dnsmasq' | tail -24
			logread | grep 'Native reconcile' | tail -8
			/usr/bin/obhod-core status 2>/dev/null || true
			netstat -ln | grep -E ':(53|1053) '
			grep -E 'MemAvailable|MemFree|MemTotal' /proc/meminfo
			cat /proc/net/dev
			cat /proc/net/arp
			ping -c1 -W2 10.12.0.2
			ip rule
			ip -6 rule
			nft list table inet obhod_native
			cat /proc/net/tcp /proc/net/tcp6 | cut -c1-100 | head -35
			cat /proc/net/snmp | grep -E '^Ip:|^Tcp:'
			dmesg | tail -10`)
	case "firewallOnly":
		return firewallOnly(r.Data)
	case "reload":
		result, err := execute(nil, "/etc/init.d/obhod", "reload")
		if err != nil {
			return "", errors.New("explicit Obhod reload failed")
		}
		return result, nil
	case "contended", "slowRecover":
		var release func() error
		var queued int
		var err error
		if r.Method == "slowRecover" {
			release, err = holdOperation()
			if err != nil {
				return "", err
			}
			defer release()
			if queued, err = queuedEvents(); err != nil {
				return "", err
			}
		}
		// Simulate fw4 owning its lock during a reload. We expect no successful
		// reply until it has been released, and the same running instance.
		file, err := holdFirewall()
		if err != nil {
			return "", err
		}
		defer file.Close()
		done := make(chan response, 1)
		go func() {
			if r.Method == "slowRecover" {
				if _, err := execute(nil, base+"control", "recover"); err != nil {
					done <- response{Error: "recovery failed under temporary fw4 contention"}
					return
				}
				done <- response{}
				return
			}
			out, err := execute(nil, "/usr/bin/obhod-core", "reconcile")
			if err != nil {
				done <- response{Error: "reconcile failed"}
				return
			}
			done <- response{Result: out}
		}()
		if r.Method == "slowRecover" {
			// Do not release the operation until the actual production
			// worker confirms that it is waiting for the settings writer.
			deadline := time.Now().Add(10 * time.Second)
			for {
				select {
				case <-done:
					return "", errors.New("control returned during a competing apply")
				case <-time.After(200 * time.Millisecond):
				}
				if n, err := queuedEvents(); err == nil && n > queued {
					break
				}
				if time.Now().After(deadline) {
					return "", errors.New("control did not queue recovery")
				}
			}
			// While an apply owns the lease and recovery is queued, a stop
			// must return an explicit busy response and leave the worker live.
			stop, err := execute(nil, "ubus", "-t", "10", "call", "obhod", "stop")
			var refused struct {
				OK    *bool
				Error string
			}
			if err != nil || json.Unmarshal([]byte(stop), &refused) != nil ||
				refused.OK == nil || *refused.OK || refused.Error != "Другая операция ещё выполняется." {
				return "", errors.New("stop not rejected during apply and recover")
			}
			// A second interface-up event must share the same waiter. If
			// both sleep on this lease, the second command will time out.
			if _, err := execute(nil, base+"control", "recover"); err != nil {
				return "", errors.New("a second recover did not share the waiter")
			}
			if n, err := queuedEvents(); err != nil || n != queued+1 {
				return "", errors.New("unexpected number of recovery waiters")
			}
			select {
			case <-done:
				return "", errors.New("recovery finished while the writer was active")
			default:
			}
			if err := release(); err != nil {
				return "", err
			}
			// Release only after the core has actually reported a failed
			// transaction. A mere delay could pass without exercising recovery.
			until := time.Now().Add(18 * time.Second)
			for {
				select {
				case <-done:
					return "", errors.New("control returned before fw4 was available")
				case <-time.After(400 * time.Millisecond):
				}
				state, err := execute(nil, exe, "status")
				var observed struct {
					NetworkPending bool
					Error          *struct{ Code string }
				}
				if err == nil && json.Unmarshal([]byte(state), &observed) == nil && observed.NetworkPending &&
					observed.Error != nil && observed.Error.Code == "firewall_failed" {
					break
				}
				if time.Now().After(until) {
					return "", errors.New("did not observe temporary firewall failure")
				}
			}
		} else {
			select {
			case <-done:
				return "", errors.New("reconcile did not wait for firewall")
			case <-time.After(900 * time.Millisecond):
			}
		}
		if err := unix.Flock(int(file.Fd()), unix.LOCK_UN); err != nil {
			return "", err
		}
		reply := <-done
		if reply.Error != "" {
			return "", errors.New(reply.Error)
		}
		if r.Method == "slowRecover" {
			return execute(nil, exe, "status")
		}
		return reply.Result, nil
	case "wan":
		if _, err := execute(nil, "ifdown", "wan"); err != nil {
			return "", err
		}
		time.Sleep(time.Second)
		if _, err := execute(nil, "ifup", "wan"); err != nil {
			return "", err
		}
		time.Sleep(4 * time.Second)
		return execute(nil, "ubus", "call", "network.interface.wan", "status")
	case "disabledRecover":
		state, err := execute(nil, "uci", "-q", "get", "obhod.main.enabled")
		if err != nil || strings.TrimSpace(state) != "0" {
			return "", errors.New("disabled service expected")
		}
		return execute(nil, base+"control", "recover")
	case "snapshot":
		return execute(nil, "/bin/sh", "/root/lab/snapshot")
	case "installLegacy":
		if err := os.Rename("/root/lab/sing-box", "/usr/bin/sing-box"); err != nil {
			return "", err
		}
		go legacyTimeline()
		return "", nil
	case "boot":
		unix.Sync()
		return execute(nil, "reboot")
	case "poweroff":
		unix.Sync()
		return execute(nil, "poweroff")
	}
	return "", errors.New("unexpected request")
}

func main() {
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil || !strings.Contains(string(cmdline), " obhod_lab=disposable") {
		panic("guest only")
	}
	tty := map[string]string{"amd64": "ttyS1", "arm64": "ttyAMA0", "mipsle": "ttyS0"}[runtime.GOARCH]
	fd, err := unix.Open("/dev/"+tty, unix.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		panic(err)
	}
	f := os.NewFile(uintptr(fd), "test-serial")
	defer f.Close()
	term, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		panic(err)
	}
	term.Iflag = unix.IGNBRK
	term.Oflag = 0
	term.Lflag = 0
	term.Cflag = unix.B115200 | unix.CS8 | unix.CREAD | unix.CLOCAL
	term.Cc[unix.VMIN] = 1
	term.Cc[unix.VTIME] = 0
	if err = unix.IoctlSetTermios(fd, unix.TCSETS, term); err != nil {
		panic(err)
	}
	in, out := json.NewDecoder(f), json.NewEncoder(f)
	if err = out.Encode(response{Result: "guest ready"}); err != nil {
		panic(err)
	}
	for {
		var rq request
		if err = in.Decode(&rq); err != nil {
			panic(err)
		}
		result, err := handle(rq)
		res := response{Result: result}
		if err != nil {
			res.Error = err.Error()
		}
		if err = out.Encode(res); err != nil {
			panic(err)
		}
		if rq.Method == "boot" || rq.Method == "poweroff" {
			return
		}
	}
}
