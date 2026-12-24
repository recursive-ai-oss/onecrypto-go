package openpgp

// Every dispatch on an algorithm identifier for verification is here.

import (
	"crypto"
	"crypto/dsa" //lint:ignore SA1019 old DSA signatures are still verified, never made
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"hash"
	"math/big"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/legacy"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/slhdsa"
	"recursiveai.org/go/onecrypto/x448"
)

type hashInfo struct {
	id   crypto.Hash
	name policy.Algorithm
	new  func() hash.Hash
	salt int // size of the version 6 salt (RFC 9580 9.5)
}

func hashFor(a packet.HashAlgorithm) (hashInfo, bool) {
	switch a {
	case packet.MD5:
		return hashInfo{crypto.MD5, policy.MD5, md5.New, 0}, true
	case packet.SHA1:
		return hashInfo{crypto.SHA1, policy.SHA1, sha1.New, 0}, true
	case packet.RIPEMD160:
		return hashInfo{crypto.RIPEMD160, ripemd160Name, legacy.NewRIPEMD160, 0}, true
	case packet.SHA224:
		return hashInfo{crypto.SHA224, policy.SHA224, sha256.New224, 16}, true
	case packet.SHA256:
		return hashInfo{crypto.SHA256, policy.SHA256, sha256.New, 16}, true
	case packet.SHA384:
		return hashInfo{crypto.SHA384, policy.SHA384, sha512.New384, 24}, true
	case packet.SHA512:
		return hashInfo{crypto.SHA512, policy.SHA512, sha512.New, 32}, true
	case packet.SHA3_256:
		return hashInfo{crypto.SHA3_256, policy.SHA3_256, func() hash.Hash { return sha3.New256() }, 16}, true
	case packet.SHA3_512:
		return hashInfo{crypto.SHA3_512, policy.SHA3_512, func() hash.Hash { return sha3.New512() }, 32}, true
	}
	return hashInfo{}, false
}

// weakSince is the date from which a signature over MD5, SHA-1 or RIPEMD-160
// is invalid: by then a chosen-prefix collision had been shown on OpenPGP
// certifications (RFC 9580 9.5 refuses recent ones).
var weakSince = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// judgeDigest applies RFC 9580 9.5 and the policy to a signature's digest.
func judgeDigest(s *packet.Signature, p *policy.Policy, now time.Time) (policy.Decision, error) {
	h, known := hashFor(s.Hash)
	name := h.name
	weak := s.Hash == packet.MD5 || s.Hash == packet.SHA1 || s.Hash == packet.RIPEMD160
	created, ok := s.CreationTime()
	if weak && (!ok || int64(created) >= weakSince.Unix()) {
		return policy.Decision{}, errs.New(errs.ErrPolicy, "openpgp: "+string(name)+" signature made after the digest was broken")
	}
	if !known {
		return policy.Decision{}, unsupported("this digest algorithm")
	}
	// The policy has no rule for RIPEMD-160, which is judged as SHA-1 is.
	if s.Hash == packet.RIPEMD160 {
		name = policy.SHA1
	}
	d := p.Check(name, policy.UseVerify, now)
	return d, d.Err()
}

var (
	oidP256    = []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}
	oidP384    = []byte{0x2b, 0x81, 0x04, 0x00, 0x22}
	oidP521    = []byte{0x2b, 0x81, 0x04, 0x00, 0x23}
	oidEd25519 = []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01}
)

var (
	oidBrainpoolP256 = []byte{0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07}
	oidBrainpoolP384 = []byte{0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b}
	oidBrainpoolP512 = []byte{0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d}
	// oidEd448 is how LibrePGP names Ed448 under the legacy EdDSA algorithm.
	oidEd448 = []byte{0x2b, 0x65, 0x71}
)

// ripemd160Name names RIPEMD-160 in warnings; the policy judges it as SHA-1.
const ripemd160Name = policy.Algorithm("RIPEMD-160")

// brainpoolCurve returns the Brainpool curve of an OID, or nil.
func brainpoolCurve(oid []byte) *brainpool.Curve {
	switch {
	case slices.Equal(oid, oidBrainpoolP256):
		return brainpool.P256r1()
	case slices.Equal(oid, oidBrainpoolP384):
		return brainpool.P384r1()
	case slices.Equal(oid, oidBrainpoolP512):
		return brainpool.P512r1()
	}
	return nil
}

// publicKey converts the key material of a signing key.
func publicKey(k *packet.PublicKey) (crypto.PublicKey, error) {
	bad := func() error { return malformed("public key") }
	num := func(i int) *big.Int { return new(big.Int).SetBytes(k.MPIs[i].Bytes) }
	switch k.Algorithm {
	case packet.RSA, packet.RSASignOnly, packet.RSAEncryptOnly:
		if len(k.MPIs) != 2 {
			return nil, bad()
		}
		e := num(1)
		if e.BitLen() > 31 || e.Int64() < 3 || e.Bit(0) == 0 {
			return nil, unsupported("this RSA exponent")
		}
		return &rsa.PublicKey{N: num(0), E: int(e.Int64())}, nil
	case packet.DSA:
		if len(k.MPIs) != 4 {
			return nil, bad()
		}
		d := &dsa.PublicKey{Parameters: dsa.Parameters{P: num(0), Q: num(1), G: num(2)}, Y: num(3)}
		q, p := d.Q.BitLen(), d.P.BitLen()
		if (q != 160 && q != 224 && q != 256) || p < 1024 || p > 3072 {
			return nil, unsupported("these DSA parameters")
		}
		return d, nil
	case packet.ECDSA:
		if c := brainpoolCurve(k.Curve); c != nil {
			if len(k.MPIs) != 1 {
				return nil, bad()
			}
			pub, err := brainpool.NewPublicKey(c, k.MPIs[0].Bytes)
			if err != nil {
				return nil, bad()
			}
			return pub, nil
		}
		var curve elliptic.Curve
		var check ecdh.Curve
		switch {
		case slices.Equal(k.Curve, oidP256):
			curve, check = elliptic.P256(), ecdh.P256()
		case slices.Equal(k.Curve, oidP384):
			curve, check = elliptic.P384(), ecdh.P384()
		case slices.Equal(k.Curve, oidP521):
			curve, check = elliptic.P521(), ecdh.P521()
		default:
			return nil, unsupported("this curve")
		}
		if len(k.MPIs) != 1 {
			return nil, bad()
		}
		point := k.MPIs[0].Bytes
		// NewPublicKey rejects a point that is not on the curve.
		if _, err := check.NewPublicKey(point); err != nil || point[0] != 4 {
			return nil, bad()
		}
		n := len(point) / 2
		return &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(point[1 : 1+n]), Y: new(big.Int).SetBytes(point[1+n:])}, nil
	case packet.EdDSALegacy:
		if slices.Equal(k.Curve, oidEd448) {
			// The native 57 octets, without a prefix.
			if len(k.MPIs) != 1 {
				return nil, bad()
			}
			b := leftPad(k.MPIs[0].Bytes, ed448.PublicKeySize)
			if len(k.MPIs[0].Bytes) == ed448.PublicKeySize+1 && k.MPIs[0].Bytes[0] == 0x40 {
				b = k.MPIs[0].Bytes[1:]
			}
			if b == nil {
				return nil, bad()
			}
			return ed448.PublicKey(b), nil
		}
		if !slices.Equal(k.Curve, oidEd25519) {
			return nil, unsupported("this curve")
		}
		if len(k.MPIs) != 1 || len(k.MPIs[0].Bytes) != 33 || k.MPIs[0].Bytes[0] != 0x40 {
			return nil, bad()
		}
		return ed25519.PublicKey(k.MPIs[0].Bytes[1:]), nil
	case packet.Ed25519:
		if len(k.Raw) != ed25519.PublicKeySize {
			return nil, bad()
		}
		return ed25519.PublicKey(k.Raw), nil
	case packet.Ed448:
		if len(k.Raw) != ed448.PublicKeySize {
			return nil, bad()
		}
		return ed448.PublicKey(k.Raw), nil
	case packet.MLDSA65Ed25519, packet.MLDSA87Ed448, packet.SLHDSASHAKE128s, packet.SLHDSASHAKE128f,
		packet.SLHDSASHAKE256s:
		return signingPublicKey(k)
	}
	return nil, unsupported("this signature algorithm")
}

// leftPad returns the integer in exactly n octets, or nil when it is longer.
func leftPad(b []byte, n int) []byte {
	if len(b) > n {
		return nil
	}
	return append(make([]byte, n-len(b), n), b...)
}

// checkValueOnce checks the signature value of s over digest under key. The
// arithmetic is not repeated for a signature m has seen, whether it verified or
// not; every other check is made again. m may be nil.
func checkValueOnce(m *keyMemo, key *packet.PublicKey, s *packet.Signature, digest []byte, p *policy.Policy, now time.Time) error {
	pub, h, err := checkUse(key, s, p, now)
	if err != nil {
		return err
	}
	if m == nil {
		return signatureHolds(pub, key, s, h, digest)
	}
	id := signatureID(key, s, digest)
	if known, failure := m.recall(id); known {
		return failure
	}
	err = signatureHolds(pub, key, s, h, digest)
	m.remember(id, err)
	return err
}

// checkUse judges everything about a signature but its value: whether the key
// can have made it and the policy accepts that key for verifying.
func checkUse(key *packet.PublicKey, s *packet.Signature, p *policy.Policy, now time.Time) (crypto.PublicKey, hashInfo, error) {
	fail := func() error { return errs.New(errs.ErrTampered, "openpgp: the signature does not check") }
	if s.Algorithm != key.Algorithm {
		return nil, hashInfo{}, fail()
	}
	if key.Algorithm == packet.RSAEncryptOnly {
		return nil, hashInfo{}, errs.New(errs.ErrPolicy, "openpgp: an encryption-only key cannot sign")
	}
	pub, err := publicKey(key)
	if err != nil {
		return nil, hashInfo{}, err
	}
	h, ok := hashFor(s.Hash)
	if !ok {
		return nil, hashInfo{}, unsupported("this digest algorithm")
	}
	if _, isDSA := pub.(*dsa.PublicKey); isDSA {
		err = p.Check(policy.DSA, policy.UseVerify, now).Err()
	} else {
		err = checkKey(p, pub, policy.UseVerify, now).Err()
	}
	if err != nil {
		return nil, hashInfo{}, err
	}
	return pub, h, nil
}

// signatureHolds checks the signature value alone, whatever any policy thinks
// of the key.
func signatureHolds(pub crypto.PublicKey, key *packet.PublicKey, s *packet.Signature, h hashInfo, digest []byte) error {
	fail := func() error { return errs.New(errs.ErrTampered, "openpgp: the signature does not check") }
	mpis := func(n int) bool { return len(s.MPIs) == n }
	valid := false
	switch pub := pub.(type) {
	case *rsa.PublicKey:
		if mpis(1) {
			sig := leftPad(s.MPIs[0].Bytes, pub.Size())
			valid = sig != nil && rsa.VerifyPKCS1v15(pub, h.id, digest, sig) == nil
		}
	case *dsa.PublicKey:
		// FIPS 186-4 4.6: the leftmost octets of the digest, up to the size
		// of q.
		n := pub.Q.BitLen() / 8
		if mpis(2) && len(digest) >= n {
			valid = dsa.Verify(pub, digest[:n], new(big.Int).SetBytes(s.MPIs[0].Bytes), new(big.Int).SetBytes(s.MPIs[1].Bytes))
		}
	case *ecdsa.PublicKey:
		if mpis(2) {
			valid = ecdsa.Verify(pub, digest, new(big.Int).SetBytes(s.MPIs[0].Bytes), new(big.Int).SetBytes(s.MPIs[1].Bytes))
		}
	case *brainpool.PublicKey:
		if mpis(2) {
			n := pub.Curve().Size()
			r, ss := leftPad(s.MPIs[0].Bytes, n), leftPad(s.MPIs[1].Bytes, n)
			valid = r != nil && ss != nil && brainpool.Verify(pub, digest, r, ss)
		}
	case ed448.PublicKey:
		// RFC 9580 5.2.3.5: a digest of at least 512 bits.
		if len(digest) < 64 {
			return errs.New(errs.ErrPolicy, "openpgp: the digest is too short for Ed448")
		}
		sig := s.Raw
		if key.Algorithm == packet.EdDSALegacy {
			sig = nil
			if mpis(2) {
				r, ss := leftPad(s.MPIs[0].Bytes, ed448.PublicKeySize), leftPad(s.MPIs[1].Bytes, ed448.PublicKeySize)
				if r != nil && ss != nil {
					sig = append(r, ss...)
				}
			}
		}
		valid = len(sig) == ed448.SignatureSize && ed448.Verify(pub, digest, sig)
	case ed25519.PublicKey:
		// RFC 9580 5.2.3.4: a digest of at least 256 bits.
		if len(digest) < 32 {
			return errs.New(errs.ErrPolicy, "openpgp: the digest is too short for Ed25519")
		}
		sig := s.Raw
		if key.Algorithm == packet.EdDSALegacy {
			sig = nil
			if mpis(2) {
				r, ss := leftPad(s.MPIs[0].Bytes, 32), leftPad(s.MPIs[1].Bytes, 32)
				if r != nil && ss != nil {
					sig = append(r, ss...)
				}
			}
		}
		valid = len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, digest, sig)
	case *pqVerifyKey:
		// RFC 9980 5.3.1.
		if len(digest) < 32 {
			return errs.New(errs.ErrPolicy, "openpgp: the digest is too short for a post-quantum signature")
		}
		valid = pub.verify(digest, s.Raw)
	case *slhdsa.PublicKey:
		// RFC 9980 6.2.1.
		if len(digest) < 32 {
			return errs.New(errs.ErrPolicy, "openpgp: the digest is too short for a post-quantum signature")
		}
		valid = slhdsa.Verify(pub, digest, s.Raw, nil) == nil
	}
	if !valid {
		return fail()
	}
	return nil
}

// versionsMatch applies RFC 9580 5.2: a key makes signatures of its own
// version, and version 3 and 4 keys those of versions 3 and 4.
func versionsMatch(key, sig uint8) bool {
	if key >= 5 || sig >= 5 {
		return key == sig
	}
	return true
}

// trailer appends what follows the signed data in a signature's digest (RFC
// 9580 5.2.4).
func trailer(h hash.Hash, s *packet.Signature, literal []byte) error {
	part, err := s.HashedPart()
	if err != nil {
		return err
	}
	h.Write(part)
	if s.Version == 3 {
		return nil
	}
	n := uint64(len(part))
	end := []byte{s.Version, 0xff}
	switch s.Version {
	case 5:
		// LibrePGP: signatures of data also cover the literal data header,
		// or six zero octets, and the count has 8 octets.
		if s.Type == packet.SigBinary || s.Type == packet.SigText {
			if literal == nil {
				literal = make([]byte, 6)
			}
			h.Write(literal)
		}
		end = append(end, byte(n>>56), byte(n>>48), byte(n>>40), byte(n>>32))
	}
	end = append(end, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	h.Write(end)
	return nil
}

// newDigest starts the digest of a signature, with the version 6 salt.
func newDigest(s *packet.Signature) (hash.Hash, error) {
	info, ok := hashFor(s.Hash)
	if !ok {
		return nil, unsupported("this digest algorithm")
	}
	h := info.new()
	if s.Version == 6 {
		if len(s.Salt) != info.salt {
			return nil, malformed("signature salt")
		}
		h.Write(s.Salt)
	}
	return h, nil
}

// checkPrefix compares the digest with the two octets the signature carries
// and then checks the signature value.
func checkPrefix(key *packet.PublicKey, s *packet.Signature, digest []byte, p *policy.Policy, now time.Time) error {
	return checkPrefixOnce(nil, key, s, digest, p, now)
}

// checkPrefixOnce is checkPrefix with checkValueOnce.
func checkPrefixOnce(m *keyMemo, key *packet.PublicKey, s *packet.Signature, digest []byte, p *policy.Policy, now time.Time) error {
	if digest[0] != s.HashPrefix[0] || digest[1] != s.HashPrefix[1] {
		return errs.New(errs.ErrTampered, "openpgp: the digest does not match the signature")
	}
	return checkValueOnce(m, key, s, digest, p, now)
}

// knownCritical reports whether every critical subpacket the signature covers
// is one that is understood (RFC 9580 5.2.3.7). No notation is.
func knownCritical(s *packet.Signature) bool {
	// Trust and regular expression subpackets (RFC 9580 5.2.3.21 and
	// 5.2.3.22) have a meaning on certifications of keys only.
	certifies := s.Type == packet.SigDirectKey || slices.Contains(certificationTypes, s.Type)
	for _, p := range s.Hashed {
		if !p.Critical {
			continue
		}
		if certifies && (p.Type == packet.SubTrust || p.Type == packet.SubRegularExpression) {
			continue
		}
		switch p.Type {
		case 2, 3, 4, 7, 9, 11, 12, 16, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 37, 39:
		default:
			return false
		}
	}
	return true
}

// publicEncryptionKey returns the public key of an encryption key in the form
// the policy judges.
func publicEncryptionKey(k *packet.PublicKey) (crypto.PublicKey, error) {
	bad := func() error { return malformed("public key") }
	point := func() []byte {
		if len(k.MPIs) != 1 {
			return nil
		}
		return k.MPIs[0].Bytes
	}
	switch k.Algorithm {
	case packet.RSA, packet.RSAEncryptOnly:
		return publicKey(k)
	case packet.X25519:
		return ecdh.X25519().NewPublicKey(k.Raw)
	case packet.X448:
		return x448.NewPublicKey(k.Raw)
	case packet.Kyber, packet.MLKEM768X25519, packet.MLKEM1024X448:
		return encapsulationKey(k)
	case packet.ECDH:
		switch {
		case slices.Equal(k.Curve, oidCurve25519):
			return ecdh.X25519().NewPublicKey(unprefixed(point(), 32))
		case slices.Equal(k.Curve, oidX448):
			return x448.NewPublicKey(unprefixed(point(), x448.PublicKeySize))
		case brainpoolCurve(k.Curve) != nil:
			return brainpool.NewPublicKey(brainpoolCurve(k.Curve), point())
		case slices.Equal(k.Curve, oidP256):
			return ecdh.P256().NewPublicKey(point())
		case slices.Equal(k.Curve, oidP384):
			return ecdh.P384().NewPublicKey(point())
		case slices.Equal(k.Curve, oidP521):
			return ecdh.P521().NewPublicKey(point())
		}
		return nil, unsupported("this curve")
	}
	return nil, bad()
}
