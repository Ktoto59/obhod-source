// SPDX-License-Identifier: GPL-3.0-or-later
//go:build native_runtime_lab

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"runtime/pprof"
	"testing"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/budget"
)

// Only a lab test executable can write these profiles. The controller
// supplies its own empty directory and starts the usual command directly.
// No listeners, forced GC, changes to shipping flags, or production paths.
func TestMain(m *testing.M) {
	dir := os.Getenv("OBHOD_TEST_PROFILE_DIR")
	if dir == "" || len(os.Args) < 2 {
		os.Exit(m.Run())
	}
	budget.Tune()
	if os.Args[1] != "run" {
		os.Exit(execute(os.Args[1:]))
	}
	os.Exit(observe(dir))
}

func createProfile(dir, name string) *os.File {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		panic(err)
	}
	return f
}

func observe(dir string) int {
	cpu := createProfile(dir, "cpu.pprof")
	defer cpu.Close()
	log := createProfile(dir, "runtime.jsonl")
	defer log.Close()
	enc := json.NewEncoder(log)
	gauges := []metrics.Sample{
		{Name: "/gc/heap/live:bytes"},
		{Name: "/gc/heap/goal:bytes"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"},
		{Name: "/memory/classes/os-stacks:bytes"},
	}
	runtime.SetBlockProfileRate(1_000_000)
	if err := pprof.StartCPUProfile(cpu); err != nil {
		panic(err)
	}
	t0 := time.Now()
	sample := func(step int) {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		metrics.Read(gauges)
		err := enc.Encode(map[string]any{
			"utc": time.Now().UTC(), "elapsedMs": time.Since(t0).Milliseconds(), "checkpoint": step,
			"heapAlloc": m.HeapAlloc, "heapObjects": m.HeapObjects, "heapSys": m.HeapSys,
			"heapInuse": m.HeapInuse, "heapIdle": m.HeapIdle, "heapReleased": m.HeapReleased,
			"stackInuse": m.StackInuse, "stackSys": m.StackSys, "sys": m.Sys, "gcSys": m.GCSys,
			"mspanSys": m.MSpanSys, "mcacheSys": m.MCacheSys, "otherSys": m.OtherSys,
			"buckHashSys": m.BuckHashSys, "totalAlloc": m.TotalAlloc, "numGC": m.NumGC,
			"pauseNs": m.PauseTotalNs, "goroutines": runtime.NumGoroutine(),
			"lastGCLive": gauges[0].Value.Uint64(), "goal": gauges[1].Value.Uint64(),
			"objectBytes": gauges[2].Value.Uint64(), "heapStackBytes": gauges[3].Value.Uint64(),
			"osStackBytes": gauges[4].Value.Uint64(),
		})
		if err != nil {
			panic(err)
		}
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		sample(0)
		for n := 1; ; {
			select {
			case <-stop:
				sample(-1)
				return
			case <-tick.C:
				if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("request-%d", n))); os.IsNotExist(err) {
					sample(0)
					continue
				} else if err != nil {
					panic(err)
				}
				sample(n)
				for _, name := range []string{"heap", "goroutine", "block", "threadcreate"} {
					f := createProfile(dir, fmt.Sprintf("%d-%s.pprof", n, name))
					if err := pprof.Lookup(name).WriteTo(f, 0); err != nil {
						panic(err)
					}
					if err := f.Close(); err != nil {
						panic(err)
					}
				}
				if err := createProfile(dir, fmt.Sprintf("done-%d", n)).Close(); err != nil {
					panic(err)
				}
				n++
			}
		}
	}()
	code := execute(os.Args[1:])
	close(stop)
	<-done
	pprof.StopCPUProfile()
	return code
}
