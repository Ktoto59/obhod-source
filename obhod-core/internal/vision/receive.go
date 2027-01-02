// SPDX-License-Identifier: GPL-3.0-or-later
package vision

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/buf"
)

type receiveState struct {
	readAccess   sync.Mutex
	filterAccess sync.Mutex
	frame        frameState
	directRead   atomic.Bool
	pending      *buf.Buffer
	delayed      error
	closed       bool
}

type filterSnapshot struct {
	isTLS, isTLS12orAbove, enableXTLS bool
	numberOfPacketToFilter            int
}

// No socket I/O under this lock. In particular Read may have to run
// concurrently with a blocked Write to let the other endpoint make progress.
func (c *VisionConn) observe(p []byte) filterSnapshot {
	c.filterAccess.Lock()
	defer c.filterAccess.Unlock()
	if c.numberOfPacketToFilter > 0 && len(p) > 0 {
		c.filterTLS([][]byte{p})
	}
	return filterSnapshot{c.isTLS, c.isTLS12orAbove, c.enableXTLS, c.numberOfPacketToFilter}
}

type frameState struct {
	matched                        int
	header                         [5]byte
	hdr                            int
	started, inFrame, done, direct bool
	content, padding               int
}

func (f *frameState) prefix() int {
	if f.matched < 16 {
		return f.matched
	}
	return 0
}

func (f *frameState) incomplete() bool {
	return !f.done && (f.inFrame || f.hdr > 0 || (f.matched > 0 && !f.started))
}

// p includes the already matched part of the initial UUID. It is at most
// 15 bytes. Keep that prefix until the peer sends enough bytes to decide.
// Compact payload in place so neither frame metadata nor padding is forwarded.
func (f *frameState) decode(p []byte, id [16]byte) (int, error) {
	if f.done {
		return len(p), nil
	}
	src := p
	if f.matched < len(id) {
		n := min(len(src), len(id))
		if !bytes.Equal(src[:n], id[:n]) {
			// Older implementations can send an entirely unframed response.
			f.done = true
			return len(p), nil
		}
		f.matched = n
		if n < len(id) {
			return 0, nil
		}
		src = src[n:]
	}
	out := 0
	for len(src) > 0 {
		if !f.inFrame {
			n := copy(f.header[f.hdr:], src)
			f.hdr += n
			src = src[n:]
			if f.hdr < len(f.header) {
				break
			}
			if f.header[0] > commandPaddingDirect {
				return 0, errors.New("vision: invalid frame command")
			}
			f.hdr = 0
			f.inFrame, f.started = true, true
			f.content = int(binary.BigEndian.Uint16(f.header[1:3]))
			f.padding = int(binary.BigEndian.Uint16(f.header[3:5]))
		}
		n := min(len(src), f.content)
		out += copy(p[out:], src[:n])
		src = src[n:]
		f.content -= n
		if f.content > 0 {
			break
		}
		n = min(len(src), f.padding)
		src = src[n:]
		f.padding -= n
		if f.padding > 0 {
			break
		}
		f.inFrame = false
		if f.header[0] != commandPaddingContinue {
			f.done = true
			f.direct = f.header[0] == commandPaddingDirect
			out += copy(p[out:], src)
			break
		}
	}
	return out, nil
}

func (c *VisionConn) drain(p []byte) (int, error) {
	n, err := c.pending.Read(p)
	if c.pending.IsEmpty() {
		c.pending.Release()
		c.pending = nil
	}
	return n, err
}

func (c *VisionConn) readDirect(p []byte) (int, error) {
	// Drain already decrypted data then bytes read ahead by the TLS layer.
	// No further read can enter the outer TLS reader after a direct command.
	if c.input.Len() != 0 {
		return c.input.Read(p)
	}
	if c.rawInput.Len() != 0 {
		return c.rawInput.Read(p)
	}
	return c.netConn.Read(p)
}

func (c *VisionConn) Read(p []byte) (int, error) {
	c.readAccess.Lock()
	defer c.readAccess.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.pending != nil {
		return c.drain(p)
	}
	if c.delayed != nil {
		err := c.delayed
		c.delayed = nil
		return 0, err
	}
	if c.frame.direct {
		return c.readDirect(p)
	}
	if c.frame.done {
		n, err := c.Conn.Read(p)
		if n > 0 && c.isPadding.Load() {
			c.observe(p[:n])
		}
		return n, err
	}
	data := p
	var scratch *buf.Buffer
	if len(p) < xrayChunkSize {
		scratch = buf.NewSize(xrayChunkSize)
		defer func() {
			if scratch != nil {
				scratch.Release()
			}
		}()
		data = scratch.Extend(xrayChunkSize)
	}
	for {
		carry := c.frame.prefix()
		copy(data[:carry], c.userUUID[:carry])
		n, err := c.Conn.Read(data[carry:])
		if n > 0 {
			count, bad := c.frame.decode(data[:carry+n], c.userUUID)
			if bad != nil {
				return 0, bad
			}
			if c.frame.direct {
				c.directRead.Store(true)
			}
			if errors.Is(err, io.EOF) && c.frame.incomplete() {
				err = io.ErrUnexpectedEOF
			}
			if count > 0 {
				if c.isPadding.Load() {
					c.observe(data[:count])
				}
				c.delayed = err
				if scratch == nil {
					return count, nil
				}
				if count <= len(p) {
					return copy(p, data[:count]), nil
				}
				scratch.Truncate(count)
				c.pending, scratch = scratch, nil
				return c.drain(p)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) && c.frame.incomplete() {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		if n == 0 {
			return 0, io.ErrNoProgress
		}
		if c.frame.direct {
			return c.readDirect(p)
		}
	}
}

func (c *VisionConn) Close() error {
	// Close before taking readAccess to release a blocked network read.
	var err error
	if c.directWrite.Load() || c.directRead.Load() {
		err = c.netConn.Close()
	} else {
		err = c.Conn.Close()
	}
	c.readAccess.Lock()
	c.closed = true
	if c.pending != nil {
		c.pending.Release()
		c.pending = nil
	}
	c.readAccess.Unlock()
	return err
}
