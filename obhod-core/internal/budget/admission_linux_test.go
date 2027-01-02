// SPDX-License-Identifier: GPL-3.0-or-later
package budget

import "testing"

// Sample actual procfs and the current hierarchy. For allocation profiling,
// place the test process in the same memory cgroup as the retention lab.
func BenchmarkAdmission(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		Available()
	}
}
