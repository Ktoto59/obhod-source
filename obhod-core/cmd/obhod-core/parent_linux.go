// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"os"
	"time"
)

func watchParent(ctx context.Context, cancel context.CancelFunc, pid int) bool {
	if pid <= 1 || pid != os.Getppid() {
		return false
	}
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if os.Getppid() != pid {
					cancel()
					return
				}
			}
		}
	}()
	return true
}
