//go:build !linux

// SPDX-License-Identifier: GPL-3.0-or-later
package budget

import "math"

func Available() int64 { return math.MaxInt64 }
func Tune()            {}
