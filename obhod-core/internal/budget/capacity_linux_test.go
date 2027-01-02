// SPDX-License-Identifier: GPL-3.0-or-later
package budget

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestKernelScratch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "counter")
	var scratch [64]byte
	if raw := readKernel(path, scratch[:]); raw != nil {
		t.Fatal("missing file")
	}
	for _, n := range []int{0, 1, 63, 64, 65, 2048, 8193, 10} {
		want := bytes.Repeat([]byte{'a'}, n)
		if err := os.WriteFile(path, want, 0600); err != nil {
			t.Fatal(err)
		}
		if got := readKernel(path, scratch[:]); !bytes.Equal(got, want) {
			t.Fatalf("read %d of %d", len(got), n)
		}
	}
	for _, value := range []string{"200\n", "max\n", "7\n", "12" + string(bytes.Repeat([]byte{' '}, 4096)) + "9"} {
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		expect := int64(-1)
		if value == "200\n" {
			expect = 200
		} else if value == "7\n" {
			expect = 7
		}
		if got := cgroup(path); got != expect {
			t.Fatalf("counter = %d, want %d", got, expect)
		}
	}
}

func TestMeminfo(t *testing.T) {
	total, available := meminfo([]byte("MemTotal:   131072 kB\nMemFree:  99 kB\nMemAvailable:  65536 kB\n"))
	if total != 128*mib || available != 64*mib {
		t.Fatal(total, available)
	}
	total, available = meminfo([]byte("MemTotal: 262144 kB\nMemAvailable: -4 kB\n"))
	if total != 256*mib || available != 0 {
		t.Fatal(total, available)
	}
}

func TestCgroupV2Hierarchy(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")
	write := func(dir, limit, used string) {
		t.Helper()
		path := filepath.Join(root, dir)
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{"memory.max": limit, "memory.current": used} {
			if v != "" {
				if err := os.WriteFile(filepath.Join(path, k), []byte(v+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	write(".", "1000", "620")
	write("jobs", "512", "500")
	write("jobs/unlimited", "max", "54")
	write("jobs/unlimited/service", "96", "62")
	write("zero", "0", "11")
	write("missing", "100", "")
	write("excess", "80", "81")
	write("../outside", "1", "1")
	for _, tc := range []struct {
		entry       string
		total, free int64
	}{
		{"2:cpu:/unused\n0::/jobs/unlimited/service\n", 96, 12},
		{"0::/jobs/unlimited", 512, 12},
		{"0::/jobs/missing/service", 512, 12},
		{"0::/zero", 0, 0},
		{"0::/missing", 100, 0},
		{"0::/excess", 80, 0},
		{"0::/", 1000, 380},
		{"0::/../outside", 1000, 380},
		{"1:memory:/jobs", 1000, 380},
		{"", 1000, 380},
	} {
		if total, free := constrained(root, tc.entry, 2048, 1024); total != tc.total || free != tc.free {
			t.Errorf("%q: got %d/%d, want %d/%d", tc.entry, total, free, tc.total, tc.free)
		}
	}
	if total, free := constrained(root, "0::/jobs/unlimited/service", 64, 6); total != 64 || free != 6 {
		t.Fatalf("overstated OS limits: %d/%d", total, free)
	}
}
