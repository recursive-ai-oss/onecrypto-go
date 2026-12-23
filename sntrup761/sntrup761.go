// Package sntrup761 is Streamlined NTRU Prime with p = 761, the lattice key
// encapsulation mechanism of SSH's sntrup761x25519-sha512 key exchange, as
// "NTRU Prime: round 3" (7 October 2020) specifies it. It is not a NIST
// standard: where one is required, use ML-KEM.
//
// The SSH exchange joins it to X25519; that construction belongs to the
// protocol and is not here.
//
//	dk, err := sntrup761.GenerateKey()
//	// publish dk.EncapsulationKey().Bytes()
//	sharedKey, ciphertext := ek.Encapsulate() // the peer
//	sharedKey, err = dk.Decapsulate(ciphertext)
//
// A ciphertext that was altered, or made for another key, is not an error: it
// gives an unrelated shared key (implicit rejection), and the mistake shows when
// what the key protects fails to authenticate. Nothing here authenticates
// either side.
//
// The private-key operations use no secret-dependent branch, table index or
// division: sampling sorts with a network, both inversions run a fixed number
// of steps, and the weight test and the rejection select with masks. Key
// generation draws again when a polynomial has no inverse, which tells only
// about a value that is thrown away.
package sntrup761

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"

	"recursiveai.org/go/onecrypto/internal/errs"
)

const (
	// EncapsulationKeySize is the size of an encoded public key.
	EncapsulationKeySize = publicBytes
	// DecapsulationKeySize is the size of an encoded private key.
	DecapsulationKeySize = 3*smallBytes + publicBytes + 32
	// CiphertextSize is the size of a ciphertext.
	CiphertextSize = roundedBytes + 32
	// SharedKeySize is the size of a shared key.
	SharedKeySize = 32
)

var (
	errEncapsulationKey = errs.New(errs.ErrFormat, "sntrup761: invalid encapsulation key")
	errDecapsulationKey = errs.New(errs.ErrFormat, "sntrup761: invalid decapsulation key")
	errNoKey            = errs.New(errs.ErrWrongKey, "sntrup761: the decapsulation key is not initialised")
	errCiphertext       = errs.New(errs.ErrFormat, "sntrup761: wrong ciphertext length")
)

// hash is Hash_b: the first half of SHA-512 over the byte b and the parts.
func hash(b byte, parts ...[]byte) (out [32]byte) {
	h := sha512.New()
	h.Write([]byte{b})
	for _, part := range parts {
		h.Write(part)
	}
	var sum [sha512.Size]byte
	copy(out[:], h.Sum(sum[:0]))
	clear(sum[:])
	return out
}

// EncapsulationKey is a public key. It is safe for concurrent use. Make one
// with [NewEncapsulationKey] or take that of a [DecapsulationKey]: the zero
// value is not a key, its Encapsulate panics and its Bytes returns nil.
type EncapsulationKey struct {
	set  bool
	h    poly
	enc  [publicBytes]byte
	hash [32]byte // Hash4 of the encoding
}

// NewEncapsulationKey reads an encoded public key. Every string of
// [EncapsulationKeySize] bytes decodes to a key, so only the length is checked;
// another length gives an error matching onecrypto.ErrFormat.
func NewEncapsulationKey(encoding []byte) (*EncapsulationKey, error) {
	if len(encoding) != EncapsulationKeySize {
		return nil, errEncapsulationKey
	}
	ek := &EncapsulationKey{set: true}
	copy(ek.enc[:], encoding)
	decodePublic(&ek.h, encoding)
	ek.hash = hash(4, encoding)
	return ek, nil
}

// Bytes returns the encoding of the key.
func (ek *EncapsulationKey) Bytes() []byte {
	if !ek.set {
		return nil
	}
	return bytes.Clone(ek.enc[:])
}

// Equal reports whether ek and x are the same key.
func (ek *EncapsulationKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(*EncapsulationKey)
	return ok && o != nil && ek.enc == o.enc
}

// encrypt returns the ciphertext of the short element whose encoding is r, with
// its confirmation hash.
func (ek *EncapsulationKey) encrypt(r *small, encoded []byte) []byte {
	var c poly
	mul(&c, &ek.h, r)
	for i := range c {
		c[i] -= int16(mod3(int32(c[i]))) // to the nearest multiple of 3
	}
	out := encodeRounded(make([]byte, 0, CiphertextSize), &c)
	inner := hash(3, encoded)
	confirm := hash(2, inner[:], ek.hash[:])
	clear(inner[:])
	clear(c[:])
	return append(out, confirm[:]...)
}

// session is HashSession(b, r, C).
func session(b byte, encoded, ciphertext []byte) []byte {
	inner := hash(3, encoded)
	key := hash(b, inner[:], ciphertext)
	clear(inner[:])
	return key[:]
}

// Encapsulate makes a shared key and the ciphertext that carries it to the
// holder of the decapsulation key, with randomness from crypto/rand.
func (ek *EncapsulationKey) Encapsulate() (sharedKey, ciphertext []byte) {
	if !ek.set {
		panic("sntrup761: the encapsulation key is not initialised")
	}
	var r small
	randomShort(&r)
	var encoded [smallBytes]byte
	encodeSmall(encoded[:], &r)
	ciphertext = ek.encrypt(&r, encoded[:])
	sharedKey = session(1, encoded[:], ciphertext)
	clear(r[:])
	clear(encoded[:])
	return sharedKey, ciphertext
}

// DecapsulationKey is a private key. It is safe for concurrent use. It has the
// method set of onecrypto.KeyAgreer. Make one with [GenerateKey] or
// [NewDecapsulationKey]: the zero value is not a key. Its Decapsulate and
// SharedSecret return an error matching onecrypto.ErrWrongKey and its Bytes
// returns nil.
type DecapsulationKey struct {
	ek      EncapsulationKey
	f, ginv small
	rho     [smallBytes]byte // what stands for r when a ciphertext is rejected
}

// String does not show the key, so that printing or logging does not leak it.
func (DecapsulationKey) String() string { return "sntrup761 decapsulation key" }

// GoString does the same for %#v.
func (v DecapsulationKey) GoString() string { return v.String() }

// GenerateKey makes a new key from crypto/rand. The error is always nil.
func GenerateKey() (*DecapsulationKey, error) {
	dk := &DecapsulationKey{ek: EncapsulationKey{set: true}}
	var g small
	for {
		randomSmall(&g)
		if inverse3(&dk.ginv, &g) == 0 {
			break
		}
	}
	randomShort(&dk.f)
	var finv poly
	inverseThree(&finv, &dk.f)
	mul(&dk.ek.h, &finv, &g)
	clear(g[:])
	clear(finv[:])
	encodePublic(dk.ek.enc[:0], &dk.ek.h)
	dk.ek.hash = hash(4, dk.ek.enc[:])
	rand.Read(dk.rho[:])
	return dk, nil
}

// NewDecapsulationKey reads a private key in the encoding of the specification:
// f, 1/g, the public key, rho and the hash of the public key. It checks the
// length, that f and 1/g use no unused digit and that the hash is that of the
// public key; anything else gives an error matching onecrypto.ErrFormat. Damage
// to f, 1/g or rho that keeps the digits valid cannot be detected.
func NewDecapsulationKey(encoding []byte) (*DecapsulationKey, error) {
	if len(encoding) != DecapsulationKeySize {
		return nil, errDecapsulationKey
	}
	dk := new(DecapsulationKey)
	bad := decodeSmall(&dk.f, encoding)
	bad |= decodeSmall(&dk.ginv, encoding[smallBytes:])
	rest := encoding[2*smallBytes:]
	ek, err := NewEncapsulationKey(rest[:publicBytes])
	if err != nil {
		return nil, errDecapsulationKey
	}
	dk.ek = *ek
	rest = rest[publicBytes:]
	copy(dk.rho[:], rest)
	ok := subtle.ConstantTimeByteEq(bad, 0) & subtle.ConstantTimeCompare(rest[smallBytes:], ek.hash[:])
	if ok != 1 {
		return nil, errDecapsulationKey
	}
	return dk, nil
}

// Bytes returns the encoding of the key, of [DecapsulationKeySize] bytes. It is
// secret.
func (dk *DecapsulationKey) Bytes() []byte {
	if !dk.ek.set {
		return nil
	}
	out := make([]byte, DecapsulationKeySize)
	encodeSmall(out, &dk.f)
	encodeSmall(out[smallBytes:], &dk.ginv)
	rest := out[2*smallBytes:]
	rest = rest[copy(rest, dk.ek.enc[:]):]
	rest = rest[copy(rest, dk.rho[:]):]
	copy(rest, dk.ek.hash[:])
	return out
}

// EncapsulationKey returns the public key.
func (dk *DecapsulationKey) EncapsulationKey() *EncapsulationKey { return &dk.ek }

// Public returns the public key, an [*EncapsulationKey].
func (dk *DecapsulationKey) Public() crypto.PublicKey { return &dk.ek }

// Equal reports whether dk and x are the same key, comparing in constant time.
func (dk *DecapsulationKey) Equal(x crypto.PrivateKey) bool {
	o, ok := x.(*DecapsulationKey)
	return ok && o != nil && subtle.ConstantTimeCompare(dk.Bytes(), o.Bytes()) == 1
}

// Decapsulate returns the shared key of a ciphertext. The only error for a key
// that was made or read is a wrong length. A ciphertext that was altered or made for another key returns an
// unrelated shared key and no error.
func (dk *DecapsulationKey) Decapsulate(ciphertext []byte) (sharedKey []byte, err error) {
	// The key that a zero value would give can be computed by anyone.
	if !dk.ek.set {
		return nil, errNoKey
	}
	if len(ciphertext) != CiphertextSize {
		return nil, errCiphertext
	}
	// Decrypt (section 2.3.4): 3fc, reduced modulo 3, times 1/g.
	var c, cf poly
	decodeRounded(&c, ciphertext[:roundedBytes])
	mul(&cf, &c, &dk.f)
	var e, r small
	for i := range e {
		e[i] = mod3(int32(modq(3 * int32(cf[i]))))
	}
	mul3(&r, &e, &dk.ginv)
	// Without weight w the result is replaced by a fixed short element.
	weight := int32(0)
	for _, v := range r {
		weight += int32(v & 1)
	}
	light := int8(nonzero(weight - w))
	for i := range r {
		var fixed int8
		if i < w {
			fixed = 1
		}
		r[i] ^= light & (r[i] ^ fixed)
	}

	// Encrypt again, and take rho in place of r if the result differs.
	var encoded [smallBytes]byte
	encodeSmall(encoded[:], &r)
	again := dk.ek.encrypt(&r, encoded[:])
	same := subtle.ConstantTimeCompare(again, ciphertext)
	subtle.ConstantTimeCopy(1-same, encoded[:], dk.rho[:])
	sharedKey = session(byte(same), encoded[:], ciphertext)

	clear(cf[:])
	clear(e[:])
	clear(r[:])
	clear(encoded[:])
	clear(again)
	return sharedKey, nil
}

// SharedSecret is Decapsulate under the name onecrypto.KeyAgreer gives it.
func (dk *DecapsulationKey) SharedSecret(ciphertext []byte) ([]byte, error) {
	return dk.Decapsulate(ciphertext)
}
