//go:build native_bench && windows && amd64

// SPDX-License-Identifier: GPL-3.0-or-later

// Isolate thread lifetime from I/O count. This process does not take a PID,
// a path, an address or a pipe name from the caller.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/control"
	winio "github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"
)

const width = 12

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func exchange(pipe bool, name string) {
	var listener net.Listener
	var err error
	if pipe {
		listener, err = control.Listen(name)
	} else {
		listener, err = net.Listen("tcp4", "127.0.0.1:0")
	}
	check(err)
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	until, _ := ctx.Deadline()
	done := make(chan struct{})
	go func() {
		defer close(done)
		in, err := listener.Accept()
		check(err)
		defer in.Close()
		check(in.SetDeadline(until))
		var scratch [1]byte
		_, err = io.ReadFull(in, scratch[:])
		check(err)
		_, err = in.Write(scratch[:])
		check(err)
		check(in.SetDeadline(time.Time{}))
	}()
	var out net.Conn
	if pipe {
		out, err = winio.DialPipeContext(ctx, "\\\\.\\pipe\\"+name)
	} else {
		out, err = (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
	}
	check(err)
	defer out.Close()
	check(out.SetDeadline(until))
	_, err = out.Write([]byte{42})
	check(err)
	var reply [1]byte
	_, err = io.ReadFull(out, reply[:])
	check(err)
	if reply[0] != 42 {
		panic("bad local reply")
	}
	check(out.SetDeadline(time.Time{}))
	<-done
}

func sample(phase string, cycle, ops int) {
	err := json.NewEncoder(os.Stdout).Encode(map[string]any{
		"phase": phase, "cycle": cycle, "opsPerWorker": ops, "width": width,
		"goroutines": runtime.NumGoroutine(), "procs": runtime.GOMAXPROCS(0),
	})
	check(err)
	var ack [1]byte
	_, err = io.ReadFull(os.Stdin, ack[:])
	check(err)
	if ack[0] != '\n' {
		panic("invalid acknowledgement")
	}
}

func cycle(dir, mode string, retire bool, index int) {
	tids := make(chan uint32, width)
	start, repeat, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	done := make(chan struct{}, width)
	for i := range width {
		go func() {
			runtime.LockOSThread()
			if !retire {
				defer runtime.UnlockOSThread()
			}
			tid := windows.GetCurrentThreadId()
			name := fmt.Sprintf("obhod-lab-%d-%d-%d", os.Getpid(), index, i)
			tids <- tid
			<-start
			for j := range 41 {
				if windows.GetCurrentThreadId() != tid {
					panic("unexpected thread switch")
				}
				switch mode {
				case "idle":
					runtime.Gosched()
				case "file":
					path := filepath.Join(dir, name)
					check(os.WriteFile(path, []byte("local"), 0600))
					check(os.Remove(path))
				case "tcp", "pipe":
					exchange(mode == "pipe", name)
				}
				if j == 0 {
					done <- struct{}{}
					<-repeat
				}
			}
			done <- struct{}{}
			<-release
			done <- struct{}{}
			// In the retire case the runtime exits this locked thread.
		}()
	}
	distinct := make(map[uint32]struct{})
	for range width {
		distinct[<-tids] = struct{}{}
	}
	if len(distinct) != width {
		panic("incomplete thread group")
	}
	sample("pinned", index, 0)
	for _, step := range []struct {
		gate  chan struct{}
		phase string
		n     int
	}{{start, "first", 1}, {repeat, "repeat", 41}, {release, "released", 41}} {
		close(step.gate)
		for range width {
			<-done
		}
		if step.phase == "released" {
			time.Sleep(time.Second)
		}
		sample(step.phase, index, step.n)
	}
}

func main() {
	if len(os.Args) != 3 {
		panic("select a local I/O mode and a thread lifetime")
	}
	mode, lifetime := os.Args[1], os.Args[2]
	switch mode {
	case "idle", "file", "tcp", "pipe":
	default:
		panic("unexpected mode")
	}
	if lifetime != "reuse" && lifetime != "retire" {
		panic("unexpected lifetime")
	}
	dir, err := os.MkdirTemp("", "obhod-handles-")
	check(err)
	defer os.Remove(dir)
	sample("start", 0, 0)
	for i := 1; i <= 3; i++ {
		cycle(dir, mode, lifetime == "retire", i)
	}
	sample("end", 3, 41)
}
