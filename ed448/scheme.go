package ed448

import (
	"crypto/sha3"
	"crypto/subtle"
	"slices"
	"sync"

	"recursiveai.org/go/onecrypto/internal/edwards448"
	"recursiveai.org/go/onecrypto/internal/mont"
)

// order is L, the prime order of the base point (RFC 8032 5.2).
var order = sync.OnceValue(func() *mont.Modulus {
	return mont.New("3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3")
})

// scalar is a number modulo L.
type scalar = mont.Element

// reduceScalar returns the little-endian number b modulo L.
func reduceScalar(b []byte) scalar {
	be := slices.Clone(b)
	slices.Reverse(be)
	var s scalar
	order().Reduce(&s, be)
	clear(be)
	return s
}

// scalarBytes returns s as 56 little-endian bytes.
func scalarBytes(s *scalar) []byte {
	b := order().Bytes(s)
	slices.Reverse(b)
	return b
}

// hash is SHAKE256(dom4(F, C) || parts, 114) (RFC 8032 5.2).
func hash(prehashed bool, context string, parts ...[]byte) []byte {
	h := sha3.NewSHAKE256()
	flag := byte(0)
	if prehashed {
		flag = 1
	}
	h.Write([]byte("SigEd448"))
	h.Write([]byte{flag, byte(len(context))})
	h.Write([]byte(context))
	for _, p := range parts {
		h.Write(p)
	}
	out := make([]byte, 114)
	h.Read(out)
	return out
}

// expand derives the secret scalar and the nonce prefix of a seed
// (RFC 8032 5.2.5).
func expand(seed []byte) (s, prefix []byte) {
	h := sha3.SumSHAKE256(seed, 114)
	s, prefix = h[:57], h[57:]
	s[0] &= 0xfc
	s[55] |= 0x80
	s[56] = 0
	return s[:56], prefix
}

func publicKey(seed []byte) []byte {
	s, prefix := expand(seed)
	var a edwards448.Point
	a.ScalarBaseMult(s)
	clear(s)
	clear(prefix)
	return a.Encode()
}

func sign(seed, message []byte, prehashed bool, context string) []byte {
	s, prefix := expand(seed)
	var a, rb edwards448.Point
	r := reduceScalar(hash(prehashed, context, prefix, message))
	rBytes := scalarBytes(&r)
	// The public key is derived again rather than read from the private key: a
	// wrong one there would let two signatures give away the secret scalar.
	pub, encodedR := edwards448.EncodePair(a.ScalarBaseMult(s), rb.ScalarBaseMult(rBytes))
	k := reduceScalar(hash(prehashed, context, encodedR, pub, message))

	// S = r + k*s mod L
	l := order()
	sm := reduceScalar(s)
	var sum scalar
	l.ToMont(&sum, &k)
	l.Mul(&sum, &sum, &sm)
	l.Add(&sum, &sum, &r)

	signature := make([]byte, SignatureSize)
	copy(signature, encodedR)
	copy(signature[57:], scalarBytes(&sum))
	clear(s)
	clear(prefix)
	clear(rBytes)
	return signature
}

// verify is RFC 8032 5.2.7, in the form without the cofactor. Everything here
// is public.
func verify(pub, message, signature []byte, prehashed bool, context string) bool {
	if len(signature) != SignatureSize || signature[113] != 0 {
		return false
	}
	var a edwards448.Point
	if !a.Decode(pub) || a.HasSmallOrder() {
		return false
	}
	s := signature[57:113]
	be := slices.Clone(s)
	slices.Reverse(be)
	var sc scalar
	if order().SetBytes(&sc, be) != 1 {
		return false
	}
	k := reduceScalar(hash(prehashed, context, signature[:57], pub, message))

	// R' = sB - kA must encode to R, which also refuses any other encoding of
	// the same point.
	var r edwards448.Point
	r.VarTimeDoubleBaseMult(scalarBytes(&k), a.Negate(&a), s)
	return subtle.ConstantTimeCompare(r.Encode(), signature[:57]) == 1
}
