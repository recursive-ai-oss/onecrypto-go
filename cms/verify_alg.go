package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	_ "crypto/md5" // registered to check existing signatures only
	"crypto/rsa"
	_ "crypto/sha1" // registered to check existing signatures only
	_ "crypto/sha256"
	_ "crypto/sha3"
	_ "crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"math/big"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
)

// Digest algorithm identifiers (RFC 3370 2, RFC 5754 2, RFC 8702 and the NIST
// registry for SHA-3).
var digestOIDs = []struct {
	hash crypto.Hash
	oid  asn1.ObjectIdentifier
}{
	{crypto.SHA256, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}},
	{crypto.SHA384, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}},
	{crypto.SHA512, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}},
	{crypto.SHA224, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}},
	{crypto.SHA3_256, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 8}},
	{crypto.SHA3_384, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 9}},
	{crypto.SHA3_512, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 10}},
	{crypto.SHA1, asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}},
	{crypto.MD5, asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5}},
}

func digestHash(a pkix.AlgorithmIdentifier) (crypto.Hash, bool) {
	// RFC 5754 2: parameters are absent, and NULL must be accepted.
	if !a.HasNullOrNoParameters() {
		return 0, false
	}
	for _, d := range digestOIDs {
		if d.oid.Equal(a.Algorithm) {
			return d.hash, true
		}
	}
	return 0, false
}

var (
	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAPSS        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidEd25519       = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidEd448         = asn1.ObjectIdentifier{1, 3, 101, 113}
)

type signatureKind uint8

const (
	kindRSA signatureKind = iota + 1
	kindPSS
	kindECDSA
	kindEd25519
	kindEd448
	kindPQ
)

// pure reports whether the signature is over the message itself and not over a
// digest of it.
func (k signatureKind) pure() bool { return k == kindEd25519 || k == kindEd448 || k == kindPQ }

var signatureOIDs = []struct {
	oid  asn1.ObjectIdentifier
	kind signatureKind
	hash crypto.Hash // 0: taken from the digest algorithm
}{
	{oidRSAEncryption, kindRSA, 0},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 4}, kindRSA, crypto.MD5},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}, kindRSA, crypto.SHA1},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 14}, kindRSA, crypto.SHA224},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, kindRSA, crypto.SHA256},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}, kindRSA, crypto.SHA384},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}, kindRSA, crypto.SHA512},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 14}, kindRSA, crypto.SHA3_256},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 15}, kindRSA, crypto.SHA3_384},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 16}, kindRSA, crypto.SHA3_512},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}, kindECDSA, crypto.SHA1},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 1}, kindECDSA, crypto.SHA224},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, kindECDSA, crypto.SHA256},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}, kindECDSA, crypto.SHA384},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}, kindECDSA, crypto.SHA512},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 10}, kindECDSA, crypto.SHA3_256},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 11}, kindECDSA, crypto.SHA3_384},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 12}, kindECDSA, crypto.SHA3_512},
	{oidEd25519, kindEd25519, 0},
	{oidEd448, kindEd448, 0},
}

// scheme is how one signature is made. mgf and salt are for RSASSA-PSS only.
type scheme struct {
	kind signatureKind
	hash crypto.Hash
	mgf  crypto.Hash
	salt int
	// oid names a post-quantum signature.
	oid asn1.ObjectIdentifier
}

// signatureScheme binds the signature algorithm to the digest algorithm.
func signatureScheme(a pkix.AlgorithmIdentifier, digest crypto.Hash) (scheme, *ruleError) {
	const rule, ref = "signature", "RFC 5652 5.3"
	if a.Algorithm.Equal(oidRSAPSS) {
		s, e := pssParameters(a.Parameters)
		if e == nil && s.hash != digest {
			e = fail(rule, "RFC 4056 3", errs.ErrFormat, "signature and digest algorithms disagree")
		}
		return s, e
	}
	if pqSignatureOID(a.Algorithm) {
		if a.Parameters != nil {
			return scheme{}, fail(rule, ref, errs.ErrFormat, "unexpected signature algorithm parameters")
		}
		return scheme{kind: kindPQ, hash: digest, oid: a.Algorithm}, nil
	}
	for _, s := range signatureOIDs {
		if !s.oid.Equal(a.Algorithm) {
			continue
		}
		okParams := a.Parameters == nil
		if s.kind == kindRSA {
			okParams = a.HasNullOrNoParameters()
		}
		if !okParams {
			return scheme{}, fail(rule, ref, errs.ErrFormat, "unexpected signature algorithm parameters")
		}
		if s.hash != 0 && s.hash != digest {
			return scheme{}, fail(rule, ref, errs.ErrFormat, "signature and digest algorithms disagree")
		}
		// RFC 8419 3.1: Ed25519 goes with SHA-512.
		if s.kind == kindEd25519 && digest != crypto.SHA512 {
			return scheme{}, fail(rule, "RFC 8419 3.1", errs.ErrFormat, "Ed25519 requires SHA-512 as digest algorithm")
		}
		// RFC 8419 3.1: Ed448 goes with SHAKE256, which nothing else here does.
		if (s.kind == kindEd448) != (digest == hashSHAKE256) || digest == hashSHAKE128 {
			return scheme{}, fail(rule, "RFC 8419 3.1", errs.ErrFormat, "signature and digest algorithms disagree")
		}
		return scheme{kind: s.kind, hash: digest}, nil
	}
	return scheme{}, fail(rule, ref, errs.ErrUnsupported, "signature algorithm %v not supported", a.Algorithm)
}

// pssParameters reads RSASSA-PSS-params (RFC 4055 3.1).
func pssParameters(params []byte) (scheme, *ruleError) {
	const rule, ref = "signature", "RFC 4055 3.1"
	bad := func() (scheme, *ruleError) {
		return scheme{}, fail(rule, ref, errs.ErrFormat, "malformed RSASSA-PSS parameters")
	}
	e, err := der.Options{MaxDepth: 8}.Decode(params)
	if err != nil || !e.IsUniversal(der.TagSequence) {
		return bad()
	}
	fields, err := e.ChildrenMax(4)
	if err != nil {
		return bad()
	}
	// Defaults: SHA-1, MGF1 with SHA-1, 20 octets of salt.
	s := scheme{kind: kindPSS, hash: crypto.SHA1, mgf: crypto.SHA1, salt: 20}
	last := -1
	for _, f := range fields {
		if f.Class != der.ClassContext || int(f.Tag) <= last || f.Tag > 3 {
			return bad()
		}
		last = int(f.Tag)
		v, err := f.Explicit()
		if err != nil {
			return bad()
		}
		switch f.Tag {
		case 0, 1:
			a, err := pkix.ParseAlgorithmIdentifier(v)
			if err != nil {
				return bad()
			}
			if f.Tag == 1 {
				if !a.Algorithm.Equal(oidMGF1) {
					return scheme{}, fail(rule, ref, errs.ErrUnsupported, "mask generation function not supported")
				}
				inner, err := der.Options{MaxDepth: 8}.Decode(a.Parameters)
				if err != nil {
					return bad()
				}
				if a, err = pkix.ParseAlgorithmIdentifier(inner); err != nil {
					return bad()
				}
			}
			h, ok := digestHash(a)
			if !ok {
				return scheme{}, fail(rule, ref, errs.ErrUnsupported, "RSASSA-PSS hash not supported")
			}
			if f.Tag == 0 {
				s.hash = h
			} else {
				s.mgf = h
			}
		case 2:
			n, err := v.Int64()
			// No modulus read here has room for a longer salt.
			if !v.IsUniversal(der.TagInteger) || err != nil || n < 0 || n > 1<<16 {
				return bad()
			}
			s.salt = int(n)
		case 3:
			n, err := v.Int64()
			if !v.IsUniversal(der.TagInteger) || err != nil || n != 1 {
				return bad()
			}
		}
	}
	return s, nil
}

// signerKey is the public key of a signer certificate, with the restrictions
// an id-RSASSA-PSS key carries.
type signerKey struct {
	pub crypto.PublicKey
	// pssOnly is true for a key that may only make RSASSA-PSS signatures.
	pssOnly bool
	// restriction, when set, fixes the hashes and the smallest salt.
	restriction *scheme
}

func certificateKey(c *pkix.Certificate) (signerKey, error) {
	a := c.PublicKey.Algorithm
	if !a.Algorithm.Equal(oidRSAPSS) {
		pub, err := c.PublicKey.Key()
		return signerKey{pub: pub}, err
	}
	// RFC 4055 1.2: the key is an RSAPublicKey under its own identifier.
	pub, err := x509.ParsePKCS1PublicKey(c.PublicKey.PublicKey)
	if err != nil {
		return signerKey{}, errs.Wrap(errs.ErrUnsupported, "cms: public key not usable", err)
	}
	k := signerKey{pub: pub, pssOnly: true}
	if a.Parameters != nil {
		s, e := pssParameters(a.Parameters)
		if e != nil {
			return signerKey{}, e.err
		}
		k.restriction = &s
	}
	return k, nil
}

// allows reports whether the key may make a signature of the scheme.
func (k signerKey) allows(s scheme) bool {
	if !k.pssOnly {
		return true
	}
	if s.kind != kindPSS {
		return false
	}
	// RFC 4055 3.3.
	r := k.restriction
	return r == nil || s.hash == r.hash && s.mgf == r.mgf && s.salt >= r.salt
}

// fits reports whether the type of the public key matches the scheme.
func (s scheme) fits(pub crypto.PublicKey) bool {
	if s.kind == kindPQ {
		a := pqAlgorithm(pub)
		return a != nil && a.OID.Equal(s.oid)
	}
	switch pub.(type) {
	case *rsa.PublicKey:
		return s.kind == kindRSA || s.kind == kindPSS
	case *ecdsa.PublicKey, *brainpool.PublicKey:
		return s.kind == kindECDSA
	case ed25519.PublicKey:
		return s.kind == kindEd25519
	case ed448.PublicKey:
		return s.kind == kindEd448
	}
	return false
}

// verify reports whether signature is good under pub, which fits the scheme.
// signed is the digest of the message, or for EdDSA the message itself.
// Nothing here is secret.
func (s scheme) verify(pub crypto.PublicKey, signed, signature []byte) bool {
	switch pub := pub.(type) {
	case *rsa.PublicKey:
		switch {
		case s.kind == kindRSA:
			return rsa.VerifyPKCS1v15(pub, s.hash, signed, signature) == nil
		case s.salt > 0 && s.mgf == s.hash:
			return rsa.VerifyPSS(pub, s.hash, signed, signature, &rsa.PSSOptions{SaltLength: s.salt, Hash: s.hash}) == nil
		}
		// crypto/rsa takes one hash for both and reads a salt length of zero
		// as "any", so it cannot check these exactly.
		return verifyPSS(pub, s.hash, s.mgf, s.salt, signed, signature)
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(pub, signed, signature)
	case ed25519.PublicKey:
		return ed25519.Verify(pub, signed, signature)
	case ed448.PublicKey:
		return ed448.Verify(pub, signed, signature)
	case *brainpool.PublicKey:
		return brainpool.VerifyASN1(pub, signed, signature)
	}
	return s.kind == kindPQ && verifyPQ(pub, signed, signature)
}

// verifyPSS is RSASSA-PSS-VERIFY (RFC 8017 8.1.2) with EMSA-PSS-VERIFY
// (9.1.2) for any pair of hashes and any salt length. It handles public values
// only.
func verifyPSS(pub *rsa.PublicKey, hash, mgf crypto.Hash, salt int, digest, signature []byte) bool {
	if pub.N == nil || pub.N.Sign() <= 0 || pub.N.Bit(0) == 0 || pub.E < 3 || pub.E&1 == 0 {
		return false
	}
	bits := pub.N.BitLen()
	hLen := hash.Size()
	if len(signature) != (bits+7)/8 || len(digest) != hLen || salt < 0 {
		return false
	}
	s := new(big.Int).SetBytes(signature)
	if s.Cmp(pub.N) >= 0 {
		return false
	}
	m := s.Exp(s, big.NewInt(int64(pub.E)), pub.N)
	emBits := bits - 1
	emLen := (emBits + 7) / 8
	if m.BitLen() > 8*emLen || salt > emLen-hLen-2 {
		return false
	}
	em := m.FillBytes(make([]byte, emLen))
	if em[emLen-1] != 0xbc {
		return false
	}
	db, h := em[:emLen-hLen-1], em[emLen-hLen-1:emLen-1]
	top := byte(0xff) >> (8*emLen - emBits)
	if db[0]&^top != 0 {
		return false
	}
	// MGF1 (RFC 8017 B.2.1).
	w := mgf.New()
	var counter [4]byte
	for i, done := uint32(0), 0; done < len(db); i++ {
		w.Reset()
		w.Write(h)
		binary.BigEndian.PutUint32(counter[:], i)
		w.Write(counter[:])
		for _, b := range w.Sum(nil) {
			if done == len(db) {
				break
			}
			db[done] ^= b
			done++
		}
	}
	db[0] &= top
	zeros := len(db) - salt - 1
	for _, b := range db[:zeros] {
		if b != 0 {
			return false
		}
	}
	if db[zeros] != 1 {
		return false
	}
	check := hash.New()
	check.Write(make([]byte, 8))
	check.Write(digest)
	check.Write(db[zeros+1:])
	return bytes.Equal(check.Sum(nil), h)
}
