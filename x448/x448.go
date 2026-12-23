// Package x448 implements the X448 function of RFC 7748 for key agreement,
// shaped like crypto/ecdh.
//
// Operations on private keys run in constant time.
//
// The raw shared secret is not a key: derive one from it with a KDF that also
// takes both public keys (RFC 7748 6.2). Nothing here authenticates the peer.
//
// The standard library has no X448; this code is not part of the Go
// Cryptographic Module and has not had an independent security audit.
package x448

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/subtle"
	"io"

	"recursiveai.org/go/onecrypto/internal/edwards448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/field448"
)

// Sizes in bytes of the encodings.
const (
	PrivateKeySize = 56
	PublicKeySize  = 56
	SharedSize     = 56
)

// PublicKey is an X448 public key: a u-coordinate.
type PublicKey struct{ u [PublicKeySize]byte }

// NewPublicKey reads a u-coordinate of 56 bytes. Only the length is checked, as
// RFC 7748 asks: a value not below p is taken modulo p, and a point of small
// order is refused when it is used.
func NewPublicKey(key []byte) (*PublicKey, error) {
	if len(key) != PublicKeySize {
		return nil, errs.New(errs.ErrFormat, "x448: a public key is 56 bytes")
	}
	k := new(PublicKey)
	copy(k.u[:], key)
	return k, nil
}

// Bytes returns a copy of the encoding of k.
func (k *PublicKey) Bytes() []byte { return bytes.Clone(k.u[:]) }

// Equal reports whether k and x have the same encoding.
func (k *PublicKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(*PublicKey)
	return ok && other != nil && k.u == other.u
}

// PrivateKey is an X448 private key. It satisfies onecrypto.KeyAgreer. Make
// one with [GenerateKey] or [NewPrivateKey].
type PrivateKey struct {
	k   [PrivateKeySize]byte
	pub PublicKey
	set bool // false in a zero value, which is not a key
}

// String does not show the key, so that printing or logging does not leak it.
func (PrivateKey) String() string { return "X448 private key" }

// GoString does the same for %#v.
func (v PrivateKey) GoString() string { return v.String() }

// GenerateKey makes a key. A nil random means crypto/rand.Reader, which every
// use outside tests should keep.
func GenerateKey(random io.Reader) (*PrivateKey, error) {
	if random == nil {
		random = rand.Reader
	}
	b := make([]byte, PrivateKeySize)
	defer clear(b)
	if _, err := io.ReadFull(random, b); err != nil {
		return nil, err
	}
	return NewPrivateKey(b)
}

// NewPrivateKey reads a private key of 56 bytes. Any such string is a key: the
// bits RFC 7748 fixes are set when it is used, and Bytes returns it unchanged.
func NewPrivateKey(key []byte) (*PrivateKey, error) {
	if len(key) != PrivateKeySize {
		return nil, errs.New(errs.ErrFormat, "x448: a private key is 56 bytes")
	}
	k := new(PrivateKey)
	copy(k.k[:], key)
	k.set = true
	k.pub.u = scalarBaseMult(&k.k)
	return k, nil
}

// Bytes returns a copy of the private key.
func (k *PrivateKey) Bytes() []byte { return bytes.Clone(k.k[:]) }

// PublicKey returns the public key of k.
func (k *PrivateKey) PublicKey() *PublicKey {
	p := k.pub
	return &p
}

// Public returns the public key of k, as a [*PublicKey].
func (k *PrivateKey) Public() crypto.PublicKey { return k.PublicKey() }

// Equal reports whether k and x are the same key, comparing in constant time.
func (k *PrivateKey) Equal(x crypto.PrivateKey) bool {
	other, ok := x.(*PrivateKey)
	return ok && other != nil && subtle.ConstantTimeCompare(k.k[:], other.k[:]) == 1
}

// ECDH returns the shared secret of k and remote. It fails, with an error
// matching onecrypto.ErrFormat, if the secret is all zero, which happens
// exactly when remote is a point of small order (RFC 7748 6.2). A zero-value
// PrivateKey fails with an error matching onecrypto.ErrWrongKey.
func (k *PrivateKey) ECDH(remote *PublicKey) ([]byte, error) {
	// Clamping would turn the zero scalar into one that everybody knows.
	if !k.set {
		return nil, errs.New(errs.ErrWrongKey, "x448: the private key is not initialised")
	}
	if remote == nil {
		return nil, errs.New(errs.ErrFormat, "x448: no public key")
	}
	s := scalarMult(&k.k, &remote.u)
	var zero [SharedSize]byte
	if subtle.ConstantTimeCompare(s[:], zero[:]) == 1 {
		return nil, errs.New(errs.ErrFormat, "x448: the public key is a point of small order")
	}
	return s[:], nil
}

// SharedSecret is [PrivateKey.ECDH] with the sender's public key as bytes.
func (k *PrivateKey) SharedSecret(fromSender []byte) ([]byte, error) {
	remote, err := NewPublicKey(fromSender)
	if err != nil {
		return nil, err
	}
	return k.ECDH(remote)
}

// clamp is decodeScalar448 of RFC 7748 section 5.
func clamp(k *[56]byte) [56]byte {
	s := *k
	s[0] &= 0xfc
	s[55] |= 0x80
	return s
}

// scalarBaseMult is X448(k, 5), computed on the isogenous edwards448, whose
// base point has precomputed multiples: kB maps to k times the point u = 5.
func scalarBaseMult(k *[56]byte) [56]byte {
	s := clamp(k)
	var p edwards448.Point
	u := p.ScalarBaseMult(s[:]).MontgomeryU()
	clear(s[:])
	return u
}

// scalarMult is X448(k, u) (RFC 7748 section 5): the Montgomery ladder.
func scalarMult(k, u *[56]byte) [56]byte {
	s := clamp(k)

	var x1, x2, z2, x3, z3 field448.Element
	x1.SetBytes(u[:]) // a value not below p is allowed
	x2.SetOne()
	x3 = x1
	z3.SetOne()
	swap := 0
	for t := 447; t >= 0; t-- {
		bit := int(s[t/8]>>(t%8)) & 1
		swap ^= bit
		field448.Swap(&x2, &x3, swap)
		field448.Swap(&z2, &z3, swap)
		swap = bit

		var a, aa, b, bb, e, c, d, da, cb, v field448.Element
		a.Add(&x2, &z2)
		aa.Square(&a)
		b.Subtract(&x2, &z2)
		bb.Square(&b)
		e.Subtract(&aa, &bb)
		c.Add(&x3, &z3)
		d.Subtract(&x3, &z3)
		da.Multiply(&d, &a)
		cb.Multiply(&c, &b)
		v.Add(&da, &cb)
		x3.Square(&v)
		v.Subtract(&da, &cb)
		v.Square(&v)
		z3.Multiply(&x1, &v)
		x2.Multiply(&aa, &bb)
		v.MultiplySmall(&e, 39081) // a24
		v.Add(&aa, &v)
		z2.Multiply(&e, &v)
	}
	field448.Swap(&x2, &x3, swap)
	field448.Swap(&z2, &z3, swap)
	z2.Invert(&z2)
	x2.Multiply(&x2, &z2)
	clear(s[:])
	return x2.Bytes()
}
