//go:build native_vm && linux && (amd64 || arm64 || mipsle)

// SPDX-License-Identifier: Apache-2.0
// Loopback-only client for the disposable guest. The host binds the reference
// servers on a private TAP. No control service is exposed on that interface.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"time"
)

const exe = "/usr/bin/obhod-core"
const local = "127.0.0.1:38474"

var destination = []byte{1, 127, 0, 0, 1, 0x47, 0x3a}

type receipt struct {
	Result     string
	Active     string
	Started    string
	PID        int
	Generation int
	OldFlows   int
}

type exchangeRequest struct {
	First, Second, Wrong json.RawMessage
	UDP, Watch           bool
}

func document(rev, base string, node json.RawMessage) []byte {
	obj := map[string]any{"schema": 1, "listen": local, "revision": rev, "base": base, "nodes": []json.RawMessage{node},
		"final": "block", "rules": []any{map[string]any{"id": "route", "cidrs": []string{"127.0.0.1/32"}, "target": "test"}}}
	b, _ := json.Marshal(obj)
	return b
}

func requestUDP(address []byte) (*net.UDPConn, error) {
	if len(address) != 10 || !bytes.Equal(address[3:8], []byte{1, 127, 0, 0, 1}) {
		return nil, errors.New("unexpected relay")
	}
	return net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(address[8:]))})
}

func tunnel(command byte) (net.Conn, []byte, error) {
	c, err := net.DialTimeout("tcp4", local, 3*time.Second)
	if err != nil {
		return nil, nil, errors.New("loopback listener absent")
	}
	c.SetDeadline(time.Now().Add(40 * time.Second))
	fail := func() (net.Conn, []byte, error) { c.Close(); return nil, nil, errors.New("invalid loopback handshake") }
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		return fail()
	}
	var reply [10]byte
	if _, err = io.ReadFull(c, reply[:2]); err != nil || reply[0] != 5 || reply[1] != 0 {
		return fail()
	}
	target := destination
	if command == 3 {
		target = []byte{1, 0, 0, 0, 0, 0, 0}
	}
	if _, err = c.Write(append([]byte{5, command, 0}, target...)); err != nil {
		return fail()
	}
	if _, err = io.ReadFull(c, reply[:]); err != nil || reply[0] != 5 {
		return fail()
	}
	return c, reply[:], nil
}

func viaUDP() (net.Conn, *net.UDPConn, error) {
	c, reply, err := tunnel(3)
	if err != nil {
		return nil, nil, err
	}
	if reply[1] != 0 {
		c.Close()
		return nil, nil, errors.New("UDP unavailable")
	}
	u, err := requestUDP(reply)
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	return c, u, nil
}

func packet(u *net.UDPConn, label string) bool {
	frame := append([]byte{0, 0, 0}, destination...)
	u.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := u.Write(append(frame, []byte("udp")...)); err != nil {
		return false
	}
	var buf [64]byte
	n, err := u.Read(buf[:])
	return err == nil && bytes.Equal(buf[:n], append(frame, []byte(label+"udp")...))
}

func get(label string, slow bool) (*http.Response, net.Conn, error) {
	c, reply, err := tunnel(1)
	if err != nil {
		return nil, nil, err
	}
	fail := func() (*http.Response, net.Conn, error) {
		c.Close()
		return nil, nil, errors.New("missing or misrouted HTTP response")
	}
	if reply[1] != 0 {
		return fail()
	}
	path := "/"
	if slow {
		path = "/slow"
	}
	if _, err = fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n", path); err != nil {
		return fail()
	}
	r, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || r.StatusCode != 200 || r.Header.Get("X-Exit") != label {
		return fail()
	}
	if slow && r.ContentLength != 2<<20 {
		return fail()
	}
	return r, c, nil
}

func shortB() bool {
	r, c, err := get("B", false)
	if err != nil {
		return false
	}
	defer c.Close()
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 2))
	return err == nil && string(b) == "B"
}

func rejected() bool {
	c, reply, err := tunnel(1)
	if err != nil {
		return false
	}
	defer c.Close()
	if reply[1] != 0 {
		return true
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n")
	var b [1]byte
	n, err := c.Read(b[:])
	return err != nil && n == 0
}

// For each run the only addresses allowed in a node are those of the
// reference peer. Credentials are random, never included in the result.
func exchange(raw json.RawMessage) (string, error) {
	var q exchangeRequest
	if json.Unmarshal(raw, &q) != nil {
		return "", errors.New("bad fixture")
	}
	for _, data := range []json.RawMessage{q.First, q.Second, q.Wrong} {
		var n struct {
			Server, ID string
			Port       int
		}
		if json.Unmarshal(data, &n) != nil || n.ID != "test" || n.Server != "10.11.0.2" || n.Port < 1024 {
			return "", errors.New("wrong fixture endpoint")
		}
	}
	dir, err := os.MkdirTemp("/tmp", "wire-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 64*time.Second)
	defer cancel()
	file, ipc := dir+"/manifest", dir+"/ipc"
	if err = os.WriteFile(file, document("a", "", q.First), 0600); err != nil {
		return "", err
	}
	cli := func(method string, data []byte) (receipt, error) {
		cmd := exec.CommandContext(ctx, exe, method, "-ipc", ipc)
		cmd.Stdin = bytes.NewReader(data)
		var reply receipt
		out, err := cmd.Output()
		if err != nil || json.Unmarshal(out, &reply) != nil {
			return reply, errors.New("guest " + method + " failed")
		}
		return reply, nil
	}
	cmd := exec.CommandContext(ctx, exe, "run", "-parent", strconv.Itoa(os.Getpid()), "-watch", "-ipc", ipc, "-config", file, "-state", dir+"/journal")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err = cmd.Start(); err != nil {
		return "", err
	}
	stopped := false
	defer func() {
		if !stopped {
			cancel()
			cmd.Wait()
		}
	}()
	var initial receipt
	if json.NewDecoder(out).Decode(&initial) != nil || initial.Result != "running" || initial.PID != cmd.Process.Pid || initial.Active != "a" {
		return "", errors.New("guest startup failed")
	}
	same := func(r receipt, rev string, gen int) bool {
		return r.PID == initial.PID && r.Started == initial.Started && r.Active == rev && r.Generation == gen
	}
	r, c, err := get("A", true)
	if err != nil {
		return "", errors.New("exit A failed")
	}
	defer c.Close()
	defer r.Body.Close()
	h := sha256.New()
	if _, err = io.CopyN(h, r.Body, 65536); err != nil {
		return "", errors.New("short A prefix")
	}
	var assoc *net.UDPConn
	if q.UDP {
		ctrl, u, err := viaUDP()
		if err != nil {
			return "", err
		}
		defer ctrl.Close()
		defer u.Close()
		assoc = u
		if !packet(assoc, "A") {
			return "", errors.New("initial datagram failed")
		}
	}
	change := document("b", "a", q.Second)
	var applied receipt
	if q.Watch {
		if os.WriteFile(file+".next", change, 0600) != nil || os.Rename(file+".next", file) != nil {
			return "", errors.New("manifest failure")
		}
		for i := 0; i < 14; i++ {
			time.Sleep(250 * time.Millisecond)
			applied, err = cli("status", nil)
			if err != nil || applied.Active == "b" {
				break
			}
		}
	} else {
		applied, err = cli("apply", change)
	}
	if err != nil || !same(applied, "b", 2) || applied.OldFlows < 1 {
		return "", errors.New("generation change failed")
	}
	// The B receiver releases the A stream only after it has been reached.
	if !shortB() {
		return "", errors.New("exit B failed")
	}
	n, err := io.Copy(h, r.Body)
	if err != nil || n+65536 != 2<<20 {
		return "", errors.New("A stream interrupted")
	}
	if q.UDP {
		if !packet(assoc, "A") {
			return "", errors.New("old UDP flow lost")
		}
		ctrl, u, err := viaUDP()
		if err != nil {
			return "", err
		}
		defer ctrl.Close()
		defer u.Close()
		if !packet(u, "B") {
			return "", errors.New("new datagram misrouted")
		}
	}
	denied, err := cli("apply", document("bad", "b", q.Wrong))
	if err != nil || !same(denied, "bad", 3) || !rejected() {
		return "", errors.New("bad credentials accepted")
	}
	last, err := cli("apply", document("good", "bad", q.Second))
	if err != nil || !same(last, "good", 4) || !shortB() {
		return "", errors.New("recovery failed")
	}
	_, err = cli("stop", nil)
	if err != nil {
		return "", err
	}
	err = cmd.Wait()
	stopped = true
	if err != nil {
		return "", errors.New("unclean guest stop")
	}
	summary, _ := json.Marshal(map[string]any{"sha256": fmt.Sprintf("%x", h.Sum(nil)), "pid": initial.PID, "started": initial.Started,
		"oldFlows": applied.OldFlows, "generation": last.Generation, "watch": q.Watch, "udp": q.UDP, "invalidAuth": true})
	return string(summary), nil
}
