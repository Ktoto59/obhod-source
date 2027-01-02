// SPDX-License-Identifier: Apache-2.0
//go:build linux && native_bench

// Measure one test child in a disposable OpenWrt VM, without installing routes.
// All fixture paths and ports are fixed by the host, no user input is accepted.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const native = "/usr/bin/obhod-core"
const baseline = "/root/lab/obhod-core-A"
const proxy = "127.0.0.1:18701"

type point struct {
	Stage                                             string
	PID                                               int
	StartTicks                                        uint64
	DecisionUs, AcknowledgedUs, ApplyClientCPUUs      int64
	ProcessExit                                       *int
	RSSKiB, HighWaterKiB, AvailableKiB, TotalKiB, FDs int
	Early                                             []string
	Exits                                             string
	PSSKiB, AnonymousKiB, FileKiB, SwapKiB            int
	Before, Settled                                   machine
	ResidentKiB                                       map[string]int
	Samples                                           []interval
	ObserverCPUUs, ObserverWallUs                     int64
	ObserverRSSKiB, ObserverPeakKiB                   int
	CPUUserTicks, CPUSystemTicks                      uint64
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func read(path string) []byte {
	b, err := os.ReadFile(path)
	must(err)
	return b
}

func optionalKB(data []byte, name string) int {
	for line := range bytes.SplitSeq(data, []byte{'\n'}) {
		if bytes.HasPrefix(line, []byte(name+":")) {
			fields := bytes.Fields(line)
			if len(fields) == 3 && string(fields[2]) == "kB" {
				n, err := strconv.Atoi(string(fields[1]))
				must(err)
				return n
			}
		}
	}
	return -1
}

func kb(data []byte, name string) int {
	n := optionalKB(data, name)
	if n < 0 {
		panic("missing counter " + name)
	}
	return n
}

type machine struct {
	Available, Free, Cached, Slab, Reclaimable, Unreclaimable int
	Buffers, Shmem, Dirty, KernelStack, PageTables            int
	Sockets, TCPInUse, UDPInUse, TCPPages, UDPPages           int
}

func system() machine {
	data := read("/proc/meminfo")
	m := machine{
		Available: kb(data, "MemAvailable"), Free: kb(data, "MemFree"),
		Cached: kb(data, "Cached"), Slab: kb(data, "Slab"),
		Reclaimable: optionalKB(data, "SReclaimable"), Unreclaimable: optionalKB(data, "SUnreclaim"),
		Buffers: optionalKB(data, "Buffers"), Shmem: optionalKB(data, "Shmem"),
		Dirty: optionalKB(data, "Dirty"), KernelStack: optionalKB(data, "KernelStack"),
		PageTables: optionalKB(data, "PageTables"),
		Sockets:    -1, TCPInUse: -1, UDPInUse: -1, TCPPages: -1, UDPPages: -1,
	}
	sock, _ := os.ReadFile("/proc/net/sockstat")
	for line := range strings.SplitSeq(string(sock), "\n") {
		fields := strings.Fields(line)
		for i := 1; i+1 < len(fields); i += 2 {
			value, err := strconv.Atoi(fields[i+1])
			if err != nil {
				continue
			}
			switch fields[0] + fields[i] {
			case "sockets:used":
				m.Sockets = value
			case "TCP:inuse":
				m.TCPInUse = value
			case "TCP:mem":
				m.TCPPages = value
			case "UDP:inuse":
				m.UDPInUse = value
			case "UDP:mem":
				m.UDPPages = value
			}
		}
	}
	return m
}

// Sample only the synthetic child and the disposable guest. Record costs
// separately. A sampled duration is not a bound on sub-interval spikes.
type interval struct {
	Us, CostUs                                               int64
	PID, RSS, Available, Cached, Slab, Anon, SockPages, Self int
}

func cpuUs() int64 {
	var r syscall.Rusage
	must(syscall.Getrusage(syscall.RUSAGE_SELF, &r))
	return (r.Utime.Nano() + r.Stime.Nano()) / 1000
}

func (p *point) watch(id *atomic.Int32, enabled bool) func() {
	p.Before = system()
	if !enabled {
		return func() {}
	}
	start := time.Now()
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		timer := time.NewTicker(250 * time.Millisecond)
		defer timer.Stop()
		for {
			select {
			case <-stop:
				return
			case <-timer.C:
				t0 := time.Now()
				cpu := cpuUs()
				m := system()
				pid := int(id.Load())
				var status []byte
				if pid > 0 {
					status, _ = os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
				}
				x := interval{
					Us: t0.Sub(start).Microseconds(), PID: pid, RSS: optionalKB(status, "VmRSS"),
					Anon: optionalKB(status, "RssAnon"), Available: m.Available, Cached: m.Cached,
					Slab: m.Slab, SockPages: -1, Self: kb(read("/proc/self/status"), "VmRSS"),
				}
				if m.TCPPages >= 0 && m.UDPPages >= 0 {
					x.SockPages = m.TCPPages + m.UDPPages
				}
				x.CostUs = time.Since(t0).Microseconds()
				p.ObserverCPUUs += cpuUs() - cpu
				p.ObserverWallUs += x.CostUs
				p.Samples = append(p.Samples, x)
			}
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}

func clientRSS() map[string]int {
	names := map[string]int{"dnsmasq": 0, "procd": 0, "ubusd": 0, "netifd": 0, "rpcd": 0,
		"uhttpd": 0, "guest": 0, "ucode": 0, "obhod": 0, "vmbench": 0}
	dirs, err := os.ReadDir("/proc")
	must(err)
	for _, dir := range dirs {
		if _, err := strconv.Atoi(dir.Name()); err != nil {
			continue
		}
		path := "/proc/" + dir.Name() + "/"
		name, _ := os.ReadFile(path + "comm")
		key := strings.TrimSpace(string(name))
		if _, ok := names[key]; ok {
			status, err := os.ReadFile(path + "status")
			if err == nil {
				names[key] += max(0, optionalKB(status, "VmRSS"))
			}
		}
	}
	return names
}

func (p *point) measure(child *exec.Cmd) {
	p.PID = child.Process.Pid
	proc := fmt.Sprintf("/proc/%d/", p.PID)
	status := read(proc + "status")
	stat := string(read(proc + "stat"))
	fields := strings.Fields(stat[strings.LastIndexByte(stat, ')')+1:])
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	must(err)
	p.StartTicks = ticks
	p.CPUUserTicks, err = strconv.ParseUint(fields[11], 10, 64)
	must(err)
	p.CPUSystemTicks, err = strconv.ParseUint(fields[12], 10, 64)
	must(err)
	p.RSSKiB = kb(status, "VmRSS")
	p.HighWaterKiB = kb(status, "VmHWM")
	fd, err := os.ReadDir(proc + "fd")
	must(err)
	p.FDs = len(fd)
	mem := read("/proc/meminfo")
	p.AvailableKiB = kb(mem, "MemAvailable")
	p.TotalKiB = kb(mem, "MemTotal")
	p.AnonymousKiB = optionalKB(status, "RssAnon")
	p.FileKiB = optionalKB(status, "RssFile")
	p.SwapKiB = optionalKB(status, "VmSwap")
	pss, _ := os.ReadFile(proc + "smaps_rollup")
	p.PSSKiB = optionalKB(pss, "Pss")
	self := read("/proc/self/status")
	p.ObserverRSSKiB = kb(self, "VmRSS")
	p.ObserverPeakKiB = kb(self, "VmHWM")
	p.ResidentKiB = clientRSS()
	p.Settled = system()
}

// One connection per observation. Only the two private test receivers return
// a one-byte A/B response. A wrong first exit must remain visible in the data.
func request(host string, port int, path string) (string, error) {
	c, err := net.DialTimeout("tcp4", proxy, 3*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	target := fmt.Sprintf("%s:%d", host, port)
	if _, err = fmt.Fprintf(c, "GET http://%s/%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, path, target); err != nil {
		return "", err
	}
	response, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	b, err := io.ReadAll(io.LimitReader(response.Body, 2))
	if err != nil {
		return "", err
	}
	if response.StatusCode != 200 || (string(b) != "A" && string(b) != "B") {
		return "", fmt.Errorf("invalid test response %d", response.StatusCode)
	}
	return string(b), nil
}

func trial(ctx context.Context, engine string) []point {
	exe := native
	if engine == "baseline" {
		exe, engine = baseline, "native"
	}
	dir, err := os.MkdirTemp("/tmp", "vmbench-")
	must(err)
	defer os.RemoveAll(dir)
	ipc := dir + "/control"
	src := dir + "/config.json"
	var child *exec.Cmd
	var current atomic.Int32
	var results []point
	stop := func() {
		if child == nil {
			return
		}
		_ = child.Process.Signal(syscall.SIGTERM)
		_ = child.Wait()
		if len(results) > 0 && results[len(results)-1].PID == child.Process.Pid {
			rc := child.ProcessState.ExitCode()
			results[len(results)-1].ProcessExit = &rc
		}
		child = nil
		current.Store(0)
	}
	defer stop()
	for i, stage := range []string{"idle", "large", "replace", "small"} {
		p := point{Stage: stage}
		prefix := fmt.Sprintf("fixtures/%s-%d", engine, i)
		must(os.Link(prefix+".list", "sites.tmp"))
		must(os.Rename("sites.tmp", "sites.json"))
		// As in the desktop test the list is ready before timing the save.
		config := read(prefix + ".json")
		finish := p.watch(&current, os.Getenv("SAMPLE_GUEST") == "1")
		start := time.Now()
		must(os.WriteFile(src+".tmp", config, 0600))
		must(os.Rename(src+".tmp", src))
		if engine == "stable" {
			stop()
			log, err := os.Create(dir + "/legacy.log")
			must(err)
			child = exec.CommandContext(ctx, "/root/lab/sing-box", "run", "-c", src)
			child.Stdout, child.Stderr = log, log
			must(child.Start())
			current.Store(int32(child.Process.Pid))
			must(log.Close())
			nextCheck := time.Second
			for {
				c, e := net.DialTimeout("tcp4", proxy, 20*time.Millisecond)
				if e == nil {
					c.Close()
					break
				}
				if time.Since(start) >= nextCheck {
					line := string(read(fmt.Sprintf("/proc/%d/stat", child.Process.Pid)))
					state := strings.Fields(line[strings.LastIndexByte(line, ')')+1:])[0]
					aborted := state == "Z" || time.Since(start) > 40*time.Second
					if aborted || time.Since(start) > 6*time.Second {
						fmt.Fprintf(os.Stderr, "stage=%s pid=%d state=%s elapsedMs=%d availableKiB=%d\n", stage,
							child.Process.Pid, state, time.Since(start).Milliseconds(), kb(read("/proc/meminfo"), "MemAvailable"))
					}
					if aborted {
						b := read(dir + "/legacy.log")
						fmt.Fprintf(os.Stderr, "legacy output %.600s\n", b)
						if state == "Z" {
							fmt.Fprintln(os.Stderr, "legacy ended", child.Wait())
							child = nil
						}
						panic("legacy start failed during " + stage)
					}
					nextCheck += 2 * time.Second
				}
				time.Sleep(5 * time.Millisecond)
			}
		} else {
			var reply struct {
				Result          string
				Generation, PID int
				Active          string
				Error           *struct{ Path, Code string }
			}
			if i == 0 {
				child = exec.CommandContext(ctx, exe, "run", "-config", src, "-ipc", ipc, "-state", dir+"/state", "-parent", strconv.Itoa(os.Getpid()))
				child.Stderr = os.Stderr
				out, e := child.StdoutPipe()
				must(e)
				must(child.Start())
				current.Store(int32(child.Process.Pid))
				must(json.NewDecoder(out).Decode(&reply))
			} else {
				call := exec.CommandContext(ctx, exe, "apply", "-ipc", ipc)
				call.Stdin = bytes.NewReader(config)
				out, e := call.Output()
				if e != nil {
					panic("apply failed: " + string(out))
				}
				p.ApplyClientCPUUs = (call.ProcessState.UserTime() + call.ProcessState.SystemTime()).Microseconds()
				must(json.Unmarshal(out, &reply))
			}
			if (i == 0 && reply.Result != "running") || (i > 0 && reply.Result != "applied") ||
				reply.PID != child.Process.Pid || reply.Generation != i+1 || reply.Active != "rev"+strconv.Itoa(i+1) {
				panic("unexpected IPC reply")
			}
			p.AcknowledgedUs = time.Since(start).Microseconds()
		}
		// Record exactly one decision. The host checks this byte against
		// the expected sequence even when every later request succeeds.
		p.Exits, err = request("127.0.0.1", 18088, "decision")
		must(err)
		p.DecisionUs = time.Since(start).Microseconds()
		// Touch the URLTest group, then verify a name in the current list.
		_, err = request("127.0.0.1", 18090, "touch")
		must(err)
		for j := 0; j < 8; j++ {
			got, err := request("x000009.bench.test", 18088, "domain")
			must(err)
			p.Exits += got
		}
		time.Sleep(2 * time.Second)
		finish()
		p.measure(child)
		results = append(results, p)
	}
	stop()
	return results
}

func main() {
	if !bytes.Contains(read("/proc/cmdline"), []byte(" obhod_lab=disposable")) ||
		len(os.Args) != 2 || (os.Args[1] != "native" && os.Args[1] != "baseline" && os.Args[1] != "stable") {
		panic("disposable OpenWrt guest required")
	}
	must(os.Chdir("/root/lab"))
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	must(json.NewEncoder(os.Stdout).Encode(trial(ctx, os.Args[1])))
}
