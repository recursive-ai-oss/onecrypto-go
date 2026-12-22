package legacy

import (
	"crypto/dsa" //lint:ignore SA1019 checking old signatures is what this package is for
	"math/big"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
)

// The sizes of DSA keys that are accepted, in bits. FIPS 186-4 stops at 3072;
// some older tools made 4096-bit keys.
const (
	minDSAModulus = 512
	maxDSAModulus = 4096
	// The shortest digest, in bytes: SHA-1 or RIPEMD-160.
	minDSADigest = 20
)

var (
	errDSAKey       = errs.New(errs.ErrFormat, "legacy: invalid DSA public key")
	errDSADigest    = errs.New(errs.ErrFormat, "legacy: DSA digest shorter than 160 bits")
	errDSAEncoding  = errs.New(errs.ErrFormat, "legacy: DSA signature is not a DER Dss-Sig-Value")
	errDSASignature = errs.New(errs.ErrTampered, "legacy: DSA signature does not verify")
)

// VerifyDSA checks a DSA signature (FIPS 186-4 4.7) over a digest, which it
// truncates to the length of q as the standard requires. It returns nil if the
// signature verifies, an error matching onecrypto.ErrTampered if it does not,
// and one matching onecrypto.ErrFormat for a key or digest that cannot be used.
//
// The key must have p of 512 to 4096 bits and q of 160, 224 or 256 bits, and
// digests shorter than 160 bits are refused. Whether the key, the digest
// algorithm and the key size are still acceptable is for the caller to decide:
// DSA is no longer approved for new signatures (FIPS 186-5), and this module
// cannot make them.
func VerifyDSA(pub *dsa.PublicKey, digest []byte, r, s *big.Int) error {
	if pub == nil || pub.P == nil || pub.Q == nil || pub.G == nil || pub.Y == nil {
		return errDSAKey
	}
	p, q := pub.P.BitLen(), pub.Q.BitLen()
	one := big.NewInt(1)
	// An element of 1 would let anyone sign.
	inRange := func(v *big.Int) bool { return v.Cmp(one) > 0 && v.Cmp(pub.P) < 0 }
	if pub.P.Sign() <= 0 || pub.Q.Sign() <= 0 || p < minDSAModulus || p > maxDSAModulus ||
		(q != 160 && q != 224 && q != 256) || pub.P.Bit(0) == 0 || pub.Q.Bit(0) == 0 ||
		!inRange(pub.G) || !inRange(pub.Y) {
		return errDSAKey
	}
	if len(digest) < minDSADigest {
		return errDSADigest
	}
	digest = digest[:min(len(digest), q/8)]
	if r == nil || s == nil || r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(pub.Q) >= 0 || s.Cmp(pub.Q) >= 0 {
		return errDSASignature
	}
	if !dsa.Verify(pub, digest, r, s) {
		return errDSASignature
	}
	return nil
}

// VerifyDSAASN1 is [VerifyDSA] for a signature in the DER form that X.509 and
// CMS use (RFC 3279 2.2.2), a SEQUENCE of r and s. Any other encoding, or bytes
// after it, is an error matching onecrypto.ErrFormat.
func VerifyDSAASN1(pub *dsa.PublicKey, digest, signature []byte) error {
	// Two integers of at most 33 content bytes each.
	if len(signature) > 80 {
		return errDSAEncoding
	}
	seq, err := der.Options{DER: true, MaxDepth: 2, MaxElements: 2}.Decode(signature)
	if err != nil || !seq.IsUniversal(16) {
		return errDSAEncoding
	}
	parts, err := seq.Children()
	if err != nil || len(parts) != 2 {
		return errDSAEncoding
	}
	r, err := parts[0].BigInt()
	if err != nil {
		return errDSAEncoding
	}
	s, err := parts[1].BigInt()
	if err != nil {
		return errDSAEncoding
	}
	return VerifyDSA(pub, digest, r, s)
}
