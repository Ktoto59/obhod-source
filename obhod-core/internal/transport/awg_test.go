//go:build with_wireguard && with_gvisor && with_awg

// SPDX-License-Identifier: GPL-3.0-or-later
package transport

import (
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"strings"
	"testing"
)

func testAWG() *config.AWG {
	return &config.AWG{Jc: 2, Jmin: 32, Jmax: 71, S1: 12, S2: 18, S3: 4, S4: 7, H1: "101-104", H2: "212", H3: "300-301", H4: "410",
		I1: "<b 0x001122><r 8><t>", I2: "<rc 10>", I3: "<rd 10>", I4: "<dz 2><r 16>", I5: "<b 0x7890>"}
}
func TestAWG(t *testing.T)         { wireExchange(t, testAWG()) }
func TestAWGWrongPSK(t *testing.T) { wireBadPSK(t, testAWG()) }
func TestAWGLimits(t *testing.T) {
	for i, a := range []config.AWG{{H1: "1\nlisten_port=1234"}, {H1: "1-2"}, {H4: "42-12"}, {I1: "<r -100>"}, {I1: "<r 1500><t>"}, {I1: "<r 4>\nprivate_key=bad"}, {S1: 65536}, {I1: "<b 0xabf>"}, {I2: "<t>garbage"}, {Jmin: 45, Jmax: 2}} {
		if err := addAWG(&a, "awg", new(strings.Builder)); err == nil {
			t.Fatal("accepted invalid parameters", i)
		}
	}
}
