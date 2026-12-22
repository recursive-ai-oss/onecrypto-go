package cms

import (
	"crypto"
	"crypto/sha3"
	"encoding/asn1"
	"io"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
)

// hashSHAKE256 stands in this package for SHAKE256 with 64 octets of output,
// the message digest RFC 8419 2.3 gives Ed448, which crypto.Hash has no value
// for. It never leaves the package: outside it, that digest is crypto.Hash(0).
const hashSHAKE256 crypto.Hash = 1 << 16

// hashSHAKE128 stands likewise for SHAKE128 with 32 octets of output, the
// digest RFC 9814 4 gives the smallest SLH-DSA SHAKE keys.
const hashSHAKE128 crypto.Hash = 1<<16 + 1

// isSHAKE reports whether h is one of the two.
func isSHAKE(h crypto.Hash) bool { return h == hashSHAKE256 || h == hashSHAKE128 }

var (
	oidSHAKE128    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 11}
	oidSHAKE256    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 12}
	oidSHAKE256Len = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 18}
)

// shake256Bits is the parameter of id-shake256-len: INTEGER 512.
var shake256Bits = []byte{2, 2, 2, 0}

// summer is as much of a hash.Hash as this package uses. Sum is called once,
// after the last Write.
type summer interface {
	io.Writer
	Sum(b []byte) []byte
}

type shake struct {
	*sha3.SHAKE
	size int
}

func (s shake) Sum(b []byte) []byte {
	out := make([]byte, s.size)
	s.Read(out)
	return append(b, out[:]...)
}

func newHash(h crypto.Hash) summer {
	if h == hashSHAKE256 {
		return shake{sha3.NewSHAKE256(), 64}
	}
	if h == hashSHAKE128 {
		return shake{sha3.NewSHAKE128(), 32}
	}
	return h.New()
}

func hashSize(h crypto.Hash) int {
	if h == hashSHAKE256 {
		return 64
	}
	if h == hashSHAKE128 {
		return 32
	}
	return h.Size()
}

// publicHash is the value callers see for a digest algorithm.
func publicHash(h crypto.Hash) crypto.Hash {
	if isSHAKE(h) {
		return 0
	}
	return h
}

// signerDigestHash reads the digest algorithm of a signer. Only here is
// SHAKE read: it goes with Ed448 and the post-quantum signatures.
func signerDigestHash(a pkix.AlgorithmIdentifier) (crypto.Hash, bool) {
	switch {
	case a.Algorithm.Equal(oidSHAKE256Len):
		return hashSHAKE256, string(a.Parameters) == string(shake256Bits)
	case a.Algorithm.Equal(oidSHAKE128):
		return hashSHAKE128, a.Parameters == nil
	case a.Algorithm.Equal(oidSHAKE256):
		// RFC 8419 2.3 gives this one no parameters.
		return hashSHAKE256, a.Parameters == nil
	}
	return digestHash(a)
}

// digestAlgorithm is written without parameters (RFC 5754 2). For SHAKE256
// that is id-shake256, whose output here is always 64 octets (RFC 8702 2). RFC
// 8419 3.1 names id-shake256-len for Ed448 with signed attributes; that form
// is read but not written, because OpenSSL reads only the other.
func digestAlgorithm(b *der.Builder, h crypto.Hash) {
	b.Sequence(func(b *der.Builder) {
		switch h {
		case hashSHAKE256:
			b.OID(oidSHAKE256)
			return
		case hashSHAKE128:
			b.OID(oidSHAKE128)
			return
		}
		for _, d := range digestOIDs {
			if d.hash == h {
				b.OID(d.oid)
			}
		}
	})
}
