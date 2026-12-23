// Package poly1305 is the Poly1305 one-time authenticator of RFC 8439 2.5, for
// protocols that build their own construction on it.
//
// A key authenticates ONE message. Two tags under the same key let an observer
// forge further ones, so derive a fresh key for every message, usually from a
// stream cipher as RFC 8439 2.6 does. To protect data use
// recursiveai.org/go/onecrypto/chacha20poly1305, which does that.
//
// The arithmetic is additions, multiplications and shifts with no branch or
// index that depends on the key or the message, and [MAC.Verify] compares in
// constant time. The length of the message is public.
package poly1305

import (
	"crypto/subtle"

	"recursiveai.org/go/onecrypto/internal/errs"
	core "recursiveai.org/go/onecrypto/internal/poly1305"
)

const (
	// KeySize is the size of a one-time key in bytes.
	KeySize = 32
	// TagSize is the size of a tag in bytes.
	TagSize = 16
)

// MAC computes the tag of one message, written to it in any number of parts.
// Once [MAC.Sum] or [MAC.Verify] has been called, the message is closed. It is
// not safe for concurrent use. Make one with [New]: the zero value has no key
// and is not usable, and its Write, Sum and Verify panic.
type MAC struct {
	keyed  bool
	state  core.State
	buf    [16]byte
	n      int
	closed bool
}

// String does not show the key, so that printing or logging does not leak it.
func (MAC) String() string { return "Poly1305" }

// GoString does the same for %#v.
func (m MAC) GoString() string { return m.String() }

// New returns the authenticator of a 32-byte one-time key. Other lengths give
// an error matching onecrypto.ErrFormat.
func New(key []byte) (*MAC, error) {
	if len(key) != KeySize {
		return nil, errs.New(errs.ErrFormat, "poly1305: key must be 32 bytes")
	}
	m := &MAC{keyed: true}
	m.state.Init((*[KeySize]byte)(key))
	return m, nil
}

// Write takes in the next part of the message. It never returns an error. It
// panics after [MAC.Sum] or [MAC.Verify]: a longer message under the same key
// would be a second message.
func (m *MAC) Write(p []byte) (int, error) {
	m.mustBeKeyed()
	if m.closed {
		panic("poly1305: write after the tag was taken")
	}
	n := len(p)
	if m.n > 0 {
		k := copy(m.buf[m.n:], p)
		m.n += k
		p = p[k:]
		if m.n < len(m.buf) {
			return n, nil
		}
		m.state.Update(m.buf[:])
		m.n = 0
	}
	whole := len(p) &^ 15
	m.state.Update(p[:whole])
	m.n = copy(m.buf[:], p[whole:])
	return n, nil
}

// mustBeKeyed stops a zero value, whose tag is zero for every message.
func (m *MAC) mustBeKeyed() {
	if !m.keyed {
		panic("poly1305: the authenticator has no key")
	}
}

func (m *MAC) tag(out *[TagSize]byte) {
	m.mustBeKeyed()
	m.closed = true
	s := m.state
	if m.n > 0 {
		s.Last(m.buf[:m.n])
	}
	s.Sum(out)
	s = core.State{}
}

// Sum appends the tag of the message to dst.
func (m *MAC) Sum(dst []byte) []byte {
	var t [TagSize]byte
	m.tag(&t)
	return append(dst, t[:]...)
}

// Verify reports whether tag is the tag of the message, comparing all 16 bytes
// in constant time. A shorter or longer tag is never right.
func (m *MAC) Verify(tag []byte) bool {
	var t [TagSize]byte
	m.tag(&t)
	return subtle.ConstantTimeCompare(t[:], tag) == 1
}
