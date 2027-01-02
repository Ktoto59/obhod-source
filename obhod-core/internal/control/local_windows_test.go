// SPDX-License-Identifier: GPL-3.0-or-later
package control

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	"golang.org/x/sys/windows"
)

// Read the effective descriptor of this test's own connected pipe. Do not
// write it to a log: it includes the interactive user's SID.
func checkPipeACL(t *testing.T, conn net.Conn) {
	t.Helper()
	file, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		t.Fatal("no pipe handle")
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.KeepAlive(sd)
	acl, defaulted, err := sd.DACL()
	if err != nil || acl == nil || defaulted || acl.AceCount != 2 {
		t.Fatal("expected two explicit permission entries", err)
	}
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	var hasUser, hasSystem bool
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 {
			t.Fatal("unexpected pipe ACE")
		}
		const fileAllAccess = 0x1f01ff
		if ace.Mask != windows.GENERIC_ALL && ace.Mask != fileAllAccess {
			t.Fatalf("unexpected pipe access mask %x", ace.Mask)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		owner, localSystem := sid.Equals(token.User.Sid), sid.Equals(system)
		if !owner && !localSystem {
			t.Fatal("unrelated principal on local IPC")
		}
		hasUser, hasSystem = hasUser || owner, hasSystem || localSystem
	}
	if !hasUser || !hasSystem {
		t.Fatal("missing local IPC principal")
	}
}

type deadlineEvent struct {
	clear bool
	err   error
}

type observedPipe struct {
	net.Conn
	events chan<- deadlineEvent
}

func (p observedPipe) SetDeadline(d time.Time) error {
	err := p.Conn.SetDeadline(d)
	p.events <- deadlineEvent{d.IsZero(), err}
	return err
}

type observedListener struct {
	net.Listener
	events chan deadlineEvent
}

func (l observedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return observedPipe{c, l.events}, nil
}

func TestLocalPipePermissionsAndDeadlineCleanup(t *testing.T) {
	name := fmt.Sprintf("obhod-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	listener, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	engine, err := core.New([]byte(`{"schema":1,"revision":"test","listen":"127.0.0.1:18100","final":"block"}`), persist.File{}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	if err := engine.CommitStart(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	done := make(chan struct{})
	l := observedListener{listener, make(chan deadlineEvent, 8)}
	go func() {
		defer close(done)
		(&Server{Engine: engine, Stop: cancel}).Serve(ctx, l)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("IPC server did not terminate")
		}
	}()
	event := func(clear bool) {
		t.Helper()
		select {
		case e := <-l.events:
			if e.clear != clear || e.err != nil {
				t.Fatalf("pipe deadline clear=%t, err=%v", e.clear, e.err)
			}
		case <-ctx.Done():
			t.Fatal("missing pipe deadline operation")
		}
	}
	client, err := dial(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIPC(client)
	event(false)
	checkPipeACL(t, client)
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := write(client, Request{IPC: core.IPC, Command: "status"}); err != nil {
		t.Fatal(err)
	}
	var r core.Reply
	if err := read(client, &r); err != nil || r.Active != "test" {
		t.Fatal("status exchange", err)
	}
	event(true)

	// A client going away before the complete request must also release
	// the two go-winio deadline handlers on the server side.
	partial, err := dial(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIPC(partial)
	event(false)
	if _, err := partial.Write([]byte{0, 0}); err != nil {
		closeIPC(partial)
		t.Fatal(err)
	}
	closeIPC(partial)
	event(true)

	pending, err := dial(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIPC(pending)
	event(false)
	cancel()
	select {
	case <-done:
		select {
		case e := <-l.events:
			if !e.clear || e.err != nil {
				t.Fatal("deadline was not cleared on shutdown", e.err)
			}
		default:
			t.Fatal("missing cleanup on shutdown")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown held by idle pipe")
	}
}
