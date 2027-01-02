// SPDX-License-Identifier: GPL-3.0-or-later
// Package budget measures system headroom outside packet handling.
package budget

import (
	"bytes"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
)

const mib = int64(1 << 20)

func meminfo(raw []byte) (total, free int64) {
	for len(raw) != 0 {
		var line []byte
		line, raw, _ = bytes.Cut(raw, []byte("\n"))
		key, value, _ := bytes.Cut(line, []byte(":"))
		if string(key) != "MemAvailable" && string(key) != "MemTotal" {
			continue
		}
		kb, err := strconv.ParseInt(string(bytes.TrimSpace(bytes.TrimSuffix(value, []byte("kB")))), 10, 64)
		if err != nil || kb < 0 || kb > math.MaxInt64/1024 {
			continue
		}
		if string(key) == "MemTotal" {
			total = kb * 1024
		} else {
			free = kb * 1024
		}
	}
	return
}

// Sizes reported by procfs and cgroupfs need not match the bytes returned.
// Use caller-owned scratch space and still read through EOF on long records.
func readKernel(path string, scratch []byte) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	data := scratch[:0]
	for {
		data = slices.Grow(data, 1)
		n, err := f.Read(data[len(data):cap(data)])
		data = data[:len(data)+n]
		if err == io.EOF {
			return data
		}
		if err != nil || n == 0 {
			return nil
		}
	}
}

func cgroup(path string) int64 {
	var scratch [64]byte
	raw := readKernel(path, scratch[:])
	if len(raw) == 0 {
		return -1
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return -1
	}
	return v
}

// Use the process's cgroup v2 hierarchy, including a shared ancestor's
// headroom. A container may expose only the root of its own namespace.
// Re-read the membership: a supervisor can move the process after startup.
func constrained(root, membership string, total, free int64) (int64, int64) {
	dir := root
	for line := range strings.SplitSeq(membership, "\n") {
		path, ok := strings.CutPrefix(line, "0::")
		if ok && filepath.IsAbs(path) && filepath.Clean(path) == path {
			dir = filepath.Join(root, path)
			break
		}
	}
	for {
		if limit := cgroup(filepath.Join(dir, "memory.max")); limit >= 0 {
			total = min(total, limit)
			if usage := cgroup(filepath.Join(dir, "memory.current")); usage >= 0 {
				free = min(free, max(0, limit-usage))
			} else {
				// A known finite cap without a readable usage cannot be
				// treated as additional headroom.
				free = 0
			}
		}
		if dir == root {
			return total, free
		}
		dir = filepath.Dir(dir)
	}
}

func capacity() (int64, int64) {
	var scratch [2048]byte
	raw := readKernel("/proc/meminfo", scratch[:])
	total, free := meminfo(raw)
	if total == 0 {
		total, free = math.MaxInt64, math.MaxInt64
	}
	membership := readKernel("/proc/self/cgroup", scratch[:])
	return constrained("/sys/fs/cgroup", string(membership), total, free)
}

// Available reserves space for the kernel, dnsmasq, fw4, LuCI and control
// commands. This is a conservative admission estimate, not an OOM guarantee.
func Available() int64 {
	total, free := capacity()
	return max(0, free-min(32*mib, max(12*mib, total/8)))
}

// Respect an explicit GOMEMLIMIT. Keep the runtime's soft target bounded
// on a small router even when no update is being prepared.
func Tune() {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	total, free := capacity()
	if total > 512*mib {
		return
	}
	limit := max(16*mib, min(total/3, free*2/3))
	debug.SetMemoryLimit(limit)
}
