// Package ffdh is Diffie-Hellman in the multiplicative group of a finite field,
// as SSH (RFC 4253 section 8, RFC 8268, RFC 4419) and other older protocols use
// it: the MODP groups of RFC 2409 and RFC 3526, and safe-prime groups the
// caller supplies. New designs should use crypto/ecdh.
//
//	g := ffdh.MODP2048()
//	key, err := g.GenerateKey()
//	// send key.PublicKey().Bytes(), receive the peer's
//	secret, err := key.SharedSecret(peer)
//
// Nothing here authenticates the peer. Without a signature over the exchange,
// whoever is in the middle agrees a secret with each side. The shared secret is
// raw: put it through a key derivation function.
//
// # Caller-supplied groups
//
// [NewGroup] checks the size, that the modulus is 11 modulo 12, which every safe
// prime above 7 is, and the range of the generator. It does NOT test whether
// the modulus or (p-1)/2 is prime: a meaningful test costs far more than the
// exchange, and a hostile peer could make a program spend it. A composite
// modulus can make the shared secret guessable and leak bits of the private
// exponent. Take a group only from a party who may know the shared secret
// anyway, in a protocol that authenticates the group, as SSH group exchange
// does with the server's signature. Use each key once.
//
// # Constant time
//
// The private exponent is used only by a fixed-window exponentiation on
// fixed-width words, whose steps depend on the size of the modulus and the
// length of the exponent, both public. The table is read whole, and the
// reductions select with masks. A protocol that strips leading zeros from the
// shared secret before hashing it, as SSH's mpint does, makes the hash take a
// time that depends on their number; with a key used once that tells an observer
// nothing of use (the "Raccoon" attack needs a reused key).
package ffdh

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"math/bits"
	"sync"

	"recursiveai.org/go/onecrypto/internal/errs"
)

const (
	minCustomBits = 2048
	maxBits       = 8192
	// defaultExponentBits is above twice the security strength of every group
	// here (NIST SP 800-56A Rev. 3 appendix D).
	defaultExponentBits = 512
)

// Group is a prime modulus and a generator. It is safe for concurrent use.
// Obtain one from a named function or [NewGroup]; the zero value is not usable.
type Group struct {
	p, g []byte
	bits int

	once sync.Once
	mod  *modulus
}

func (g *Group) modulus() *modulus {
	g.once.Do(func() { g.mod = newModulus(g.p) })
	return g.mod
}

func named(prime string) func() *Group {
	return sync.OnceValue(func() *Group {
		p, err := hex.DecodeString(prime)
		if err != nil {
			panic("ffdh: bad constant")
		}
		return &Group{p: p, g: []byte{2}, bits: 8 * len(p)}
	})
}

var (
	legacy768  = named(prime768)
	legacy1024 = named(prime1024)
	modp1536   = named(prime1536)
	modp2048   = named(prime2048)
	modp3072   = named(prime3072)
	modp4096   = named(prime4096)
	modp6144   = named(prime6144)
	modp8192   = named(prime8192)
)

// LegacyMODP768 returns the 768-bit group 1 of RFC 2409 section 6.1. It is
// breakable: use it only to talk to something that offers nothing else.
func LegacyMODP768() *Group { return legacy768() }

// LegacyMODP1024 returns the 1024-bit group 2 of RFC 2409 section 6.2, SSH's
// diffie-hellman-group1-sha1. It is within reach of a well-funded attacker: use
// it only to talk to something that offers nothing better.
func LegacyMODP1024() *Group { return legacy1024() }

// MODP1536 returns the 1536-bit group 5 of RFC 3526 section 2, which is below
// the 2048 bits asked of new systems.
func MODP1536() *Group { return modp1536() }

// MODP2048 returns the 2048-bit group 14 of RFC 3526 section 3.
func MODP2048() *Group { return modp2048() }

// MODP3072 returns the 3072-bit group 15 of RFC 3526 section 4.
func MODP3072() *Group { return modp3072() }

// MODP4096 returns the 4096-bit group 16 of RFC 3526 section 5.
func MODP4096() *Group { return modp4096() }

// MODP6144 returns the 6144-bit group 17 of RFC 3526 section 6.
func MODP6144() *Group { return modp6144() }

// MODP8192 returns the 8192-bit group 18 of RFC 3526 section 7.
func MODP8192() *Group { return modp8192() }

func trim(b []byte) []byte { return bytes.TrimLeft(b, "\x00") }

// inRange reports whether the public number x, without leading zeros, is in
// [2, p-2].
func inRange(x, p []byte) bool {
	if len(x) == 0 || len(x) == 1 && x[0] < 2 || len(x) > len(p) {
		return false
	}
	if len(x) < len(p) {
		return true
	}
	below := bytes.Clone(p)
	below[len(below)-1]-- // p is odd: p-1, without a borrow
	return bytes.Compare(x, below) < 0
}

// NewGroup returns the group of a safe prime p of 2048 to 8192 bits and a
// generator g, both big-endian; leading zeros are ignored. A smaller modulus
// gives an error matching onecrypto.ErrPolicy, a larger one onecrypto.ErrLimit,
// and a modulus that cannot be a safe prime or a generator outside [2, p-2]
// onecrypto.ErrFormat. Primality is not tested: see the package documentation
// for what a caller must know about the group.
func NewGroup(p, g []byte) (*Group, error) {
	p, g = trim(p), trim(g)
	// The length is checked before anything is computed from it.
	if len(p) > maxBits/8 {
		return nil, errs.New(errs.ErrLimit, "ffdh: modulus above 8192 bits")
	}
	var size int
	if len(p) > 0 {
		size = 8*(len(p)-1) + bits.Len8(p[0])
	}
	if size < minCustomBits {
		return nil, errs.New(errs.ErrPolicy, "ffdh: modulus below 2048 bits")
	}
	// A safe prime above 7 is 3 modulo 4 and 2 modulo 3. 256 is 1 modulo 3, so
	// the bytes add up to the remainder.
	sum := 0
	for _, b := range p {
		sum += int(b)
	}
	if p[len(p)-1]&3 != 3 || sum%3 != 2 {
		return nil, errs.New(errs.ErrFormat, "ffdh: the modulus is not a safe prime")
	}
	if !inRange(g, p) {
		return nil, errs.New(errs.ErrFormat, "ffdh: generator out of range")
	}
	return &Group{p: bytes.Clone(p), g: bytes.Clone(g), bits: size}, nil
}

// P returns the modulus, big-endian.
func (g *Group) P() []byte { return bytes.Clone(g.p) }

// G returns the generator, big-endian and without leading zeros.
func (g *Group) G() []byte { return bytes.Clone(g.g) }

// Bits returns the size of the modulus in bits.
func (g *Group) Bits() int { return g.bits }

// Size returns the length in bytes of public values and shared secrets.
func (g *Group) Size() int { return len(g.p) }

func (g *Group) equal(o *Group) bool {
	return g == o || bytes.Equal(g.p, o.p) && bytes.Equal(g.g, o.g)
}

// minExponentBits is twice the security strength of a group of this size.
func (g *Group) minExponentBits() int {
	switch {
	case g.bits < 2048:
		return 160
	case g.bits < 3072:
		return 224
	case g.bits < 4096:
		return 256
	case g.bits < 6144:
		return 304
	case g.bits < 8192:
		return 352
	}
	return 400
}

// PublicKey is g^x mod p for some private x, or a value received from a peer
// that passed the range check.
type PublicKey struct {
	group *Group
	y     []byte // Size bytes
}

// NewPublicKey reads a peer's public value, big-endian; leading zeros, such as
// the sign byte of an SSH mpint, are ignored. A value outside [2, p-2] gives an
// error matching onecrypto.ErrFormat. This is the partial validation of NIST SP
// 800-56A Rev. 3 section 5.6.2.3.2; with a safe prime it leaves no small
// subgroup to be confined to.
func (g *Group) NewPublicKey(y []byte) (*PublicKey, error) {
	y = trim(y)
	if !inRange(y, g.p) {
		return nil, errs.New(errs.ErrFormat, "ffdh: public value out of range")
	}
	full := make([]byte, g.Size())
	copy(full[len(full)-len(y):], y)
	return &PublicKey{g, full}, nil
}

// Bytes returns the value in [Group.Size] bytes, big-endian, leading zeros
// included.
func (k *PublicKey) Bytes() []byte { return bytes.Clone(k.y) }

// Group returns the group of the key.
func (k *PublicKey) Group() *Group { return k.group }

// Equal reports whether k and x are the same value in the same group.
func (k *PublicKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(*PublicKey)
	return ok && o != nil && k.group.equal(o.group) && bytes.Equal(k.y, o.y)
}

// PrivateKey is a secret exponent in a group. It is safe for concurrent use. It
// has the method set of onecrypto.KeyAgreer. Make one with
// [Group.GenerateKey], [Group.GenerateKeyOfLength] or [Group.NewPrivateKey]:
// the zero value is not a key, and its SharedSecret returns an error matching
// onecrypto.ErrWrongKey.
type PrivateKey struct {
	public *PublicKey
	x      []byte
}

// String does not show the key, so that printing or logging does not leak it.
func (PrivateKey) String() string { return "finite-field Diffie-Hellman private key" }

// GoString does the same for %#v.
func (k PrivateKey) GoString() string { return k.String() }

// GenerateKey makes a key from crypto/rand with an exponent of 512 bits, which
// is above twice the security strength of every group here.
func (g *Group) GenerateKey() (*PrivateKey, error) {
	return g.GenerateKeyOfLength(min(defaultExponentBits, g.bits-2))
}

// GenerateKeyOfLength makes a key with a random exponent below 2^n. SSH asks
// for at least twice the length of the longest key derived from the exchange
// (RFC 4419 section 6.2), 1024 for a 512-bit one. An n below twice the strength
// of the group (160 to 400 bits, by size) gives an error matching
// onecrypto.ErrPolicy, one above the size of the modulus less 2 an error
// matching onecrypto.ErrFormat.
func (g *Group) GenerateKeyOfLength(n int) (*PrivateKey, error) {
	if n < g.minExponentBits() {
		return nil, errs.New(errs.ErrPolicy, "ffdh: private exponent too short for the group")
	}
	if n > g.bits-2 {
		return nil, errs.New(errs.ErrFormat, "ffdh: private exponent longer than the group")
	}
	x := make([]byte, (n+7)/8)
	for {
		rand.Read(x)
		x[0] &= 0xff >> (8*len(x) - n)
		// 0 and 1 are not used (RFC 4253 section 8). Drawing one of them has no
		// real chance of happening, and a value drawn again is discarded.
		var high byte
		for _, b := range x[:len(x)-1] {
			high |= b
		}
		if high != 0 || x[len(x)-1] > 1 {
			return g.key(x), nil
		}
	}
}

// NewPrivateKey reads a private exponent, big-endian, in [2, p-2]; anything
// else gives an error matching onecrypto.ErrFormat. The time it and
// [PrivateKey.SharedSecret] take depends on the length of x, up to
// [Group.Size], so pass it at a fixed length.
func (g *Group) NewPrivateKey(x []byte) (*PrivateKey, error) {
	bad := errs.New(errs.ErrFormat, "ffdh: private exponent out of range")
	if extra := len(x) - g.Size(); extra > 0 {
		var high byte
		for _, b := range x[:extra] {
			high |= b
		}
		if high != 0 {
			return nil, bad
		}
		x = x[extra:]
	}
	if len(x) == 0 {
		return nil, bad
	}
	m := g.modulus()
	n := len(m.m)
	v, limit := make([]uint64, n), make([]uint64, n)
	setBytes(v, x)
	// 2 <= x and x <= p-2, by the borrows of x-2 and (p-2)-x.
	var low, high uint64
	for i := range v {
		var two uint64
		if i == 0 {
			two = 2
		}
		_, low = bits.Sub64(v[i], two, low)
	}
	var borrow uint64
	for i := range limit {
		var two uint64
		if i == 0 {
			two = 2
		}
		limit[i], borrow = bits.Sub64(m.m[i], two, borrow)
	}
	for i := range v {
		_, high = bits.Sub64(limit[i], v[i], high)
	}
	clear(v)
	if low|high != 0 {
		return nil, bad
	}
	return g.key(bytes.Clone(x)), nil
}

func (g *Group) key(x []byte) *PrivateKey {
	m := g.modulus()
	base := make([]uint64, len(m.m))
	setBytes(base, g.g)
	y := make([]byte, g.Size())
	toBytes(y, m.exp(base, x))
	return &PrivateKey{&PublicKey{g, y}, x}
}

// PublicKey returns g^x mod p.
func (k *PrivateKey) PublicKey() *PublicKey { return k.public }

// Public returns the public key, a [*PublicKey].
func (k *PrivateKey) Public() crypto.PublicKey { return k.public }

// Group returns the group of the key.
func (k *PrivateKey) Group() *Group { return k.public.group }

// Bytes returns a copy of the private exponent, big-endian. It is secret.
func (k *PrivateKey) Bytes() []byte { return bytes.Clone(k.x) }

// Equal reports whether k and x are the same exponent in the same group,
// whatever leading zeros each was read with, comparing in constant time. A
// zero value equals nothing.
func (k *PrivateKey) Equal(x crypto.PrivateKey) bool {
	o, ok := x.(*PrivateKey)
	if !ok || o == nil || k.public == nil || o.public == nil || !k.Group().equal(o.Group()) {
		return false
	}
	// Neither exponent is longer than Size.
	a, b := make([]byte, k.Group().Size()), make([]byte, o.Group().Size())
	copy(a[len(a)-len(k.x):], k.x)
	copy(b[len(b)-len(o.x):], o.x)
	same := subtle.ConstantTimeCompare(a, b) == 1
	clear(a)
	clear(b)
	return same
}

// SharedSecret returns peer^x mod p in [Group.Size] bytes, leading zeros
// included, for a peer value as [Group.NewPublicKey] reads it. A value out of
// range, and one that gives the degenerate secret 0, 1 or p-1 (NIST SP 800-56A
// Rev. 3 section 5.7.1.1), give an error matching onecrypto.ErrFormat; a safe
// prime never yields the latter for a key made by GenerateKey.
func (k *PrivateKey) SharedSecret(peer []byte) ([]byte, error) {
	if k.public == nil {
		return nil, errs.New(errs.ErrWrongKey, "ffdh: the private key is not initialised")
	}
	g := k.Group()
	pub, err := g.NewPublicKey(peer)
	if err != nil {
		return nil, err
	}
	m := g.modulus()
	base := make([]uint64, len(m.m))
	setBytes(base, pub.y)
	z := m.exp(base, k.x)
	secret := make([]byte, g.Size())
	toBytes(secret, z)
	clear(z)

	small := make([]byte, g.Size())
	degenerate := subtle.ConstantTimeCompare(secret, small)
	small[len(small)-1] = 1
	degenerate |= subtle.ConstantTimeCompare(secret, small)
	last := bytes.Clone(g.p)
	last[len(last)-1]--
	degenerate |= subtle.ConstantTimeCompare(secret, last)
	if degenerate != 0 {
		clear(secret)
		return nil, errs.New(errs.ErrFormat, "ffdh: degenerate shared secret")
	}
	return secret, nil
}
