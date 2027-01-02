// SPDX-License-Identifier: GPL-3.0-or-later
package router

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreflightPreservesRunningProfile(t *testing.T) {
	const legacy = `{"version":1,"profile":{"version":6,
		"tunnels":[{"id":"a","type":"socks5","server":"127.0.0.1","serverPort":29105}],
		"routing":{"activeTunnelId":"a","trafficMode":"tun","listenPort":1080,"dnsTtl":120,
		"dnsBootstrap":"8.8.8.8","updateInterval":"12h"}},
		"options":{"interfaces":["br-lan"],"manageDns":true,"bootstrapDoH":["1.1.1.1"]},
		"config":{"old":"keep this"},"subscription":{"url":"https://example.invalid/private"}}`
	for _, tc := range []struct {
		name, candidate, want string
	}{
		{"previous OpenWrt release", legacy, "valid"},
		{"no replacement DNS", strings.Replace(legacy, `["1.1.1.1"]`, "[]", 1), "invalid_config"},
		{"unsupported DNS", strings.Replace(legacy, "1.1.1.1", "192.0.2.1", 1), "invalid_config"},
		{"already native", strings.Replace(legacy, `"version":1`, `"version":1,"backend":"native"`, 1), "conflict"},
		{"pending revision", strings.Replace(legacy, `"version":1`, `"version":1,"nativePending":"live"`, 1), "conflict"},
		{"truncated", legacy[:len(legacy)-2], "invalid_config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "settings.json")
			if err := os.WriteFile(path, []byte(tc.candidate), 0600); err != nil {
				t.Fatal(err)
			}
			reply := preflight(path)
			got := reply.Result
			if reply.Error != nil {
				got = reply.Error.Code
			}
			if got != tc.want {
				t.Fatalf("got %q (%+v), want %q", got, reply.Error, tc.want)
			}
			if body, err := os.ReadFile(path); err != nil || string(body) != tc.candidate {
				t.Fatal("preflight changed the source settings")
			}
		})
	}
}
