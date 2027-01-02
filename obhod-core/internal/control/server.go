// SPDX-License-Identifier: GPL-3.0-or-later
package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/budget"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
)

type Request struct {
	Settled  bool            `json:"settled,omitempty"`
	Managed  bool            `json:"managed,omitempty"`
	IPC      int             `json:"ipc"`
	Command  string          `json:"command"`
	Base     string          `json:"base,omitempty"`
	Revision string          `json:"revision,omitempty"`
	Config   json.RawMessage `json:"config,omitempty"`
	Metrics  bool            `json:"metrics,omitempty"`
	Events   bool            `json:"events,omitempty"`
}

const maxFrame = config.MaxDocument + 4096

// go-winio does not stop the two deadline timers on Close. Clear them on
// every path, otherwise a burst retains each pipe until its original timeout.
func closeIPC(c net.Conn) {
	_ = c.SetDeadline(time.Time{})
	_ = c.Close()
}

func write(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxFrame {
		return errors.New("frame too large")
	}
	if err = binary.Write(w, binary.BigEndian, uint32(len(b))); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
func read(r io.Reader, v any) error {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return err
	}
	if n > maxFrame || n == 0 {
		return errors.New("bad frame size")
	}
	if n > 64<<10 && int64(n)*4 > budget.Available() {
		return config.Fail("resource_limit", "ipc", "not enough memory for frame")
	}
	b := make([]byte, int(n))
	if _, err := io.ReadFull(r, b); err != nil {
		return errors.New("incomplete frame")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}
func Call(path string, req Request) core.Reply {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	fail := func() core.Reply {
		return core.Failure(config.Fail("unavailable", "ipc", "cannot confirm running core"))
	}
	conn, err := dial(ctx, path)
	if err != nil {
		return fail()
	}
	defer closeIPC(conn)
	conn.SetDeadline(time.Now().Add(25 * time.Second))
	if err = write(conn, req); err != nil {
		return fail()
	}
	var reply core.Reply
	if err = read(conn, &reply); err != nil {
		return fail()
	}
	if reply.IPC != core.IPC {
		return core.Failure(config.Fail("incompatible", "ipc", "unsupported IPC version"))
	}
	return reply
}

type Server struct {
	Managed bool
	Engine  *core.Engine
	Source  string
	Stop    context.CancelFunc
}

func (s *Server) dispatch(req Request) core.Reply {
	if req.IPC != core.IPC {
		return core.Failure(config.Fail("incompatible", "ipc", "unsupported IPC version"))
	}
	// A profile-managed process has a second journal in its client. A raw
	// CLI document cannot represent the corresponding subscription, lists
	// or UI edits. This is an accidental-write guard, not an ACL.
	if s.Managed && !req.Managed {
		switch req.Command {
		case "apply", "rollback", "discard", "reload":
			return core.Failure(config.Fail("conflict", "profile", "save through the owning client to keep the profile and core in sync"))
		}
	}
	switch req.Command {
	case "status":
		status := s.Engine.Status
		if req.Settled {
			status = s.Engine.SettledStatus
		}
		r := status(req.Metrics)
		r.Managed = s.Managed
		if req.Events {
			r.Events = s.Engine.Events(false)
		}
		return r
	case "clear-logs":
		s.Engine.Events(true)
		return core.Reply{IPC: core.IPC, Result: "cleared"}
	case "reconcile":
		return s.Engine.Reconcile()
	case "apply", "plan", "rollback", "plan-rollback", "discard":
		return s.Engine.Change(req.Command, req.Config, req.Base, req.Revision)
	case "reload":
		raw, err := s.load()
		if err != nil {
			return s.Engine.Reject(err)
		}
		return s.Engine.Change("apply", raw, req.Base, "")
	case "stop":
		r := s.Engine.Status(false)
		r.Result = "stopping"
		r.Error = nil
		return r
	default:
		return core.Failure(config.Invalid("command", "unknown command"))
	}
}

func (s *Server) Serve(ctx context.Context, l net.Listener) {
	closeListener := context.AfterFunc(ctx, func() { l.Close() })
	defer closeListener()
	var wg sync.WaitGroup
	defer wg.Wait()
	limit := make(chan struct{}, 4)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case limit <- struct{}{}:
		default:
			c.Close()
			continue
		}
		wg.Go(func() {
			defer func() { closeIPC(c); <-limit }()
			cancelRead := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer cancelRead()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			var q Request
			if err := read(c, &q); err != nil {
				if config.Public(err).Code == "resource_limit" {
					write(c, core.Failure(err))
					return
				}
				write(c, core.Failure(config.Invalid("ipc", "bad request")))
				return
			}
			reply := s.dispatch(q)
			write(c, reply)
			if reply.Result == "stopping" {
				s.Stop()
			}
		})
	}
}
func (s *Server) load() ([]byte, error) {
	if s.Source == "" || s.Source == "-" {
		return nil, config.Invalid("source", "reload needs a committed file")
	}
	var last error
	for i := 0; i < 3; i++ {
		raw, err := config.ReadFile(s.Source, config.MaxDocument)
		if err == nil && json.Valid(raw) {
			return raw, nil
		}
		last = err
		if last == nil {
			last = config.Invalid("$", "invalid or incomplete JSON")
		}
		time.Sleep(35 * time.Millisecond)
	}
	return nil, last
}
