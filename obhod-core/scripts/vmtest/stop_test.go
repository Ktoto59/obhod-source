//go:build native_vm && linux && (amd64 || arm64 || mipsle)

// SPDX-License-Identifier: Apache-2.0
package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStopCompletionBeforeFirstTick(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "ifindex")
	if err := os.WriteFile(present, []byte("11\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		index string
		want  any
	}{
		{filepath.Join(dir, "absent"), false},
		{present, "11"},
		{dir, "unreadable"},
	} {
		done := make(chan struct{})
		close(done)
		rows := observeStop(time.Now(), done, []string{tc.index}, tc.index)
		last := rows[len(rows)-1]
		if len(rows) != 2 || last["atReturn"] != true || last[tc.index] != tc.want {
			t.Fatalf("expected explicit observation %v on return, got %v", tc.want, rows)
		}
	}
}
