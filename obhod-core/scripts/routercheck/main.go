//go:build native_bench && linux

// SPDX-License-Identifier: Apache-2.0
// Stand-alone check for an isolated OpenWrt bench without Python or a compiler.
// The two sinks reply locally. They cannot relay traffic. No UCI, TUN, procd,
// persistent profile, DNS or pre-existing control socket is used.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"time"
)

const binary = "/usr/bin/obhod-core"
const loop = "127.0.0.1:0"
const size = 2 << 20

type receipt struct {
	PID, Generation, OldFlows int
	Active, Started, Result   string
	Error                     *struct{ Code, Path string }
}

type receivers struct {
	target  string
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	seen    []string
}

func (r *receivers) finish() { r.once.Do(func() { close(r.release) }) }

func (r *receivers) serve(l net.Listener, label string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go r.handle(c, label)
	}
}

func (r *receivers) handle(c net.Conn, label string) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(75 * time.Second))
	input := bufio.NewReader(io.LimitReader(c, 8192))
	req, err := http.ReadRequest(input)
	if err != nil || req.Method != "CONNECT" || req.Host != r.target {
		return
	}
	if _, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	req, err = http.ReadRequest(input)
	if err != nil || req.Method != "GET" || req.Host != r.target {
		return
	}
	r.mu.Lock()
	r.seen = append(r.seen, label+req.URL.Path)
	r.mu.Unlock()
	if req.URL.Path != "/large" {
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n%s", label)
		return
	}
	if label != "A" {
		return
	}
	fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", size)
	var block [16384]byte
	for i := range block {
		block[i] = byte(i)
	}
	for offset := 0; offset < size; offset += len(block) {
		if offset == 65536 {
			<-r.release
		}
		if _, err = c.Write(block[:]); err != nil {
			return
		}
	}
}

func (r *receivers) request(proxy, path string) (*http.Response, net.Conn, error) {
	c, err := net.DialTimeout("tcp4", proxy, 5*time.Second)
	if err != nil {
		return nil, nil, err
	}
	c.SetDeadline(time.Now().Add(80 * time.Second))
	if _, err = fmt.Fprintf(c, "GET http://%s%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", r.target, path, r.target); err == nil {
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err == nil && resp.StatusCode == 200 {
			return resp, c, nil
		}
	}
	c.Close()
	return nil, nil, errors.New("missing response from the test receiver")
}

func (r *receivers) check(proxy, path, want string) error {
	resp, c, err := r.request(proxy, path)
	if err != nil {
		return err
	}
	defer c.Close()
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2))
	if err != nil || string(b) != want {
		return errors.New("wrong exit for " + path)
	}
	return nil
}

func run() (map[string]any, error) {
	f, err := os.Open(binary)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	f.Close()
	if err != nil {
		return nil, err
	}
	hash := fmt.Sprintf("%x", h.Sum(nil))
	dir, err := os.MkdirTemp("/tmp", "obhod-loop-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	target, err := net.Listen("tcp4", loop)
	if err != nil {
		return nil, err
	}
	defer target.Close()
	r := &receivers{target: target.Addr().String(), release: make(chan struct{})}
	defer r.finish()
	var nodes []map[string]any
	for _, name := range []string{"A", "B"} {
		l, err := net.Listen("tcp4", loop)
		if err != nil {
			return nil, err
		}
		defer l.Close()
		go r.serve(l, name)
		nodes = append(nodes, map[string]any{"id": name, "type": "http", "server": "127.0.0.1", "port": l.Addr().(*net.TCPAddr).Port})
	}
	available, err := net.Listen("tcp4", loop)
	if err != nil {
		return nil, err
	}
	proxy := available.Addr().String()
	available.Close()
	cfg := func(rev, base, exit string) []byte {
		raw, _ := json.Marshal(map[string]any{
			"schema": 1, "mode": "local-proxy", "listen": proxy, "nodes": nodes,
			"revision": rev, "base": base, "final": "block", "rules": []map[string]any{{
				"id": "check", "cidrs": []string{"127.0.0.1/32"}, "ports": []int{target.Addr().(*net.TCPAddr).Port}, "target": exit,
			}},
		})
		return raw
	}
	ipc := dir + "/test.sock"
	src := dir + "/config.json"
	if err = os.WriteFile(src, cfg("r1", "", "A"), 0600); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, binary, "run", "-config", src, "-ipc", ipc, "-state", dir+"/state", "-parent", strconv.Itoa(os.Getpid()))
	out, err := child.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = child.Start(); err != nil {
		return nil, err
	}
	defer func() {
		if child.ProcessState == nil {
			cancel()
			child.Wait()
		}
	}()
	var started receipt
	if json.NewDecoder(out).Decode(&started) != nil || started.Result != "running" || started.PID != child.Process.Pid ||
		started.Started == "" || started.Active != "r1" || started.Generation != 1 {
		return nil, errors.New("test process did not start")
	}
	call := func(method string, input []byte, code int, extra ...string) (receipt, error) {
		cmd := exec.CommandContext(ctx, binary, append([]string{method, "-ipc", ipc}, extra...)...)
		cmd.Stdin = bytes.NewReader(input)
		data, err := cmd.Output()
		var got receipt
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code || json.Unmarshal(data, &got) != nil || err != nil && code == 0 {
			return got, errors.New("test command failed: " + method)
		}
		return got, nil
	}
	same := func(v receipt, rev string, n int) bool {
		return v.PID == started.PID && v.Started == started.Started && v.Active == rev && v.Generation == n
	}
	resp, c, err := r.request(proxy, "/large")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	defer c.Close()
	defer r.finish()
	digest := sha256.New()
	if resp.ContentLength != size {
		return nil, errors.New("size mismatch")
	}
	if _, err = io.CopyN(digest, resp.Body, 65536); err != nil {
		return nil, err
	}
	changed, err := call("apply", cfg("r2", "r1", "B"), 0)
	if err != nil || !same(changed, "r2", 2) || changed.Result != "applied" || changed.OldFlows < 1 {
		return nil, errors.New("A not retained during switch")
	}
	if err = r.check(proxy, "/new", "B"); err != nil {
		return nil, err
	}
	denied, err := call("apply", cfg("broken", "r2", "missing"), 2)
	if err != nil || denied.Error == nil || denied.Error.Path != "$.rules[0].target" {
		return nil, errors.New("invalid revision not diagnosed")
	}
	state, err := call("status", nil, 0)
	if err != nil || !same(state, "r2", 2) {
		return nil, errors.New("lost confirmed revision")
	}
	if err = r.check(proxy, "/rejected", "B"); err != nil {
		return nil, err
	}
	r.finish()
	n, err := io.Copy(digest, resp.Body)
	sum := fmt.Sprintf("%x", digest.Sum(nil))
	if err != nil || n+65536 != size || sum != "91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938" {
		return nil, errors.New("download integrity failure")
	}
	restored, err := call("rollback", nil, 0, "-base", "r2", "-revision", "r3")
	if err != nil || !same(restored, "r3", 3) {
		return nil, errors.New("rollback failed")
	}
	if err = r.check(proxy, "/rollback", "A"); err != nil {
		return nil, err
	}
	if _, err = call("stop", nil, 0); err != nil {
		return nil, err
	}
	if child.Wait() != nil {
		return nil, errors.New("test process did not stop cleanly")
	}
	target.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
	unexpected, err := target.Accept()
	if err == nil {
		unexpected.Close()
		return nil, errors.New("direct connection observed")
	}
	if !os.IsTimeout(err) {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if fmt.Sprint(r.seen) != "[A/large B/new B/rejected A/rollback]" {
		return nil, errors.New("unexpected receiver sequence")
	}
	return map[string]any{"result": "PASS", "scope": "loopback", "arch": runtime.GOARCH, "binary": hash,
		"pid": started.PID, "started": started.Started, "generation": restored.Generation, "oldFlows": changed.OldFlows,
		"rejected": denied.Error.Path, "events": append([]string(nil), r.seen...), "size": size, "sha256": sum, "direct": 0}, nil
}

func main() {
	if len(os.Args) != 2 || os.Args[1] != "--loopback" {
		fmt.Fprintln(os.Stderr, "Isolated lab only. Usage: obhod-router-check --loopback")
		os.Exit(2)
	}
	report, err := run()
	if err != nil {
		json.NewEncoder(os.Stdout).Encode(map[string]any{"result": "FAIL", "error": err.Error()})
		os.Exit(1)
	}
	json.NewEncoder(os.Stdout).Encode(report)
}
