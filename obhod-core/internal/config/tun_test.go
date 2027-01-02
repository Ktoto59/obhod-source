// SPDX-License-Identifier: GPL-3.0-or-later
package config

import "testing"

func TestTunAddressAndRouteValidation(t *testing.T) {
	for _, c := range []struct {
		address string
		routes  []string
		ok      bool
	}{
		{"172.19.0.1/30", []string{"0.0.0.0/0"}, true},
		{"172.19.0.2/30", []string{"0.0.0.0/0"}, false},
		{"172.19.0.0/30", []string{"0.0.0.0/0"}, false},
		{"172.19.0.1/30", []string{"0.0.0.0/0", "0.0.0.0/0"}, false},
		{"10.0.0.1/7", []string{"0.0.0.0/0"}, false},
		{"fdfe:dcba:9876::1/126", []string{"::/0"}, true},
		{"fdfe:dcba:9876::1/126", []string{"::ffff:192.0.2.0/120"}, false},
		{"::ffff:10.0.0.1/120", []string{"::/0"}, false},
	} {
		cfg := &Tun{Name: "obhod-test", Addresses: []string{c.address}, Routes: c.routes}
		if err := ValidateTun(cfg); (err == nil) != c.ok {
			t.Errorf("%v: %v", c, err)
		}
	}
}
