// SPDX-License-Identifier: GPL-3.0-or-later
package resolver

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	bolt "github.com/sagernet/bbolt"
)

const MaxFake = 131070

var (
	fake4  = netip.MustParsePrefix("198.18.0.0/15")
	fake6  = netip.MustParsePrefix("2001:2::/48")
	bucket = []byte("obhod-fake-v1")
)

type Fake struct{ db *bolt.DB }

func Open(path string) (*Fake, error) {
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error { _, err := tx.CreateBucketIfNotExists(bucket); return err })
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Fake{db}, nil
}
func (s *Fake) Close() error    { return s.db.Close() }
func InRange(a netip.Addr) bool { return fake4.Contains(a) || fake6.Contains(a) }
func key(id uint32) []byte      { b := make([]byte, 5); binary.BigEndian.PutUint32(b[1:], id); return b }
func address(id uint32, ipv6 bool) netip.Addr {
	if ipv6 {
		a := fake6.Addr().As16()
		binary.BigEndian.PutUint32(a[12:], id)
		return netip.AddrFrom16(a)
	}
	a := fake4.Addr().As4()
	binary.BigEndian.PutUint32(a[:], binary.BigEndian.Uint32(a[:])+id)
	return netip.AddrFrom4(a)
}
func (s *Fake) Lookup(a netip.Addr) (name string, ok bool) {
	if !InRange(a) {
		return "", false
	}
	var id uint32
	if a.Is4() {
		raw := a.As4()
		base := fake4.Addr().As4()
		id = binary.BigEndian.Uint32(raw[:]) - binary.BigEndian.Uint32(base[:])
	} else {
		raw := a.As16()
		id = binary.BigEndian.Uint32(raw[12:])
	}
	if id == 0 || id > MaxFake || address(id, a.Is6()) != a {
		return "", false
	}
	err := s.db.View(func(tx *bolt.Tx) error { name = string(tx.Bucket(bucket).Get(key(id))); return nil })
	return name, err == nil && config.ValidDomain(name)
}

// Named keys start with a label byte. Reverse entries start with NUL.
// Sequence, forward mapping and reverse mapping share the same synced commit.
func (s *Fake) Assign(name string, v6 bool) (netip.Addr, error) {
	if !config.ValidDomain(name) {
		return netip.Addr{}, ErrFailed
	}
	var id uint32
	lookup := func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket)
		data := b.Get([]byte(name))
		if data == nil {
			return nil
		}
		if len(data) != 4 {
			return ErrFailed
		}
		id = binary.BigEndian.Uint32(data)
		if id == 0 || id > MaxFake || string(b.Get(key(id))) != name {
			return ErrFailed
		}
		return nil
	}
	if err := s.db.View(lookup); err != nil {
		return netip.Addr{}, err
	}
	if id == 0 {
		err := s.db.Update(func(tx *bolt.Tx) error {
			if err := lookup(tx); err != nil || id != 0 {
				return err
			}
			b := tx.Bucket(bucket)
			seq, err := b.NextSequence()
			if err != nil {
				return err
			}
			if seq > MaxFake {
				return errors.New("FakeIP address budget exhausted")
			}
			id = uint32(seq)
			k := key(id)
			if b.Get(k) != nil {
				return ErrFailed
			}
			if err = b.Put(k, []byte(name)); err != nil {
				return err
			}
			return b.Put([]byte(name), k[1:])
		})
		if err != nil {
			return netip.Addr{}, err
		}
	}
	return address(id, v6), nil
}
