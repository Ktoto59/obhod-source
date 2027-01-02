// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"golang.org/x/sys/windows"
	"os"
)

func watchParent(ctx context.Context, cancel context.CancelFunc, pid int) bool {
	if pid <= 0 || pid != os.Getppid() {
		return false
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	go func() {
		defer windows.CloseHandle(h)
		for ctx.Err() == nil {
			signaled, err := windows.WaitForSingleObject(h, 1000)
			if err != nil || signaled != uint32(windows.WAIT_TIMEOUT) {
				cancel()
				return
			}
		}
	}()
	return true
}
