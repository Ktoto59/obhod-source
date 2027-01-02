// SPDX-License-Identifier: GPL-3.0-or-later
package control

import (
	"context"
	"errors"
	"net"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	winio "github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"
)

const Default = "obhod-native-v1"

func pipe(name string) (string, error) {
	if !config.ID(name) {
		return "", errors.New("invalid pipe name")
	}
	return `\\.\pipe\` + name, nil
}
func Listen(name string) (net.Listener, error) {
	path, err := pipe(name)
	if err != nil {
		return nil, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	acl := "D:P(A;;GA;;;SY)(A;;GA;;;" + user.User.Sid.String() + ")"
	return winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: acl, InputBufferSize: 16384, OutputBufferSize: 16384})
}
func dial(ctx context.Context, name string) (net.Conn, error) {
	path, err := pipe(name)
	if err != nil {
		return nil, err
	}
	return winio.DialPipeContext(ctx, path)
}
