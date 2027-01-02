// SPDX-License-Identifier: GPL-3.0-or-later
package device

import (
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
)

type policyState struct{}

func (d *Driver) platform(t *config.Tun) error {
	log := logger.NOP()
	fail := config.Fail("tun_failed", "$.tun", "no physical default interface")
	monitor, err := tun.NewNetworkUpdateMonitor(log)
	if err != nil {
		return fail
	}
	if monitor.Start() != nil {
		return fail
	}
	d.cleanup = append(d.cleanup, func() { monitor.Close() })
	finder := d.options.InterfaceFinder
	current, err := tun.NewDefaultInterfaceMonitor(monitor, log, tun.DefaultInterfaceMonitorOptions{InterfaceFinder: finder})
	if err != nil {
		return fail
	}
	current.RegisterMyInterface(t.Name)
	if current.Start() != nil {
		return fail
	}
	d.cleanup = append(d.cleanup, func() { current.Close() })
	if current.DefaultInterface() == nil {
		return fail
	}
	d.options.AutoRoute = true
	d.options.InterfaceMonitor = current
	d.dialer.Control = control.BindToInterfaceFunc(finder, func(_, _ string) (string, int, error) {
		nic := current.DefaultInterface()
		if nic == nil || nic.Name == t.Name {
			return "", -1, tun.ErrNoRoute
		}
		return nic.Name, nic.Index, nil
	})
	return nil
}
func (d *Driver) addresses(*config.Tun) error { return nil }
func (d *Driver) routes(*config.Tun) error    { return nil }
