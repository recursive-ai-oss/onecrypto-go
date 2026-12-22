package cms

// Post-quantum signers: ML-DSA (RFC 9882), SLH-DSA (RFC 9814), composite
// ML-DSA (draft-ietf-lamps-cms-composite-sigs) and the hash-based signatures
// (RFC 9708 and, for XMSS, the identifiers of RFC 9802). Each signs the signed
// attributes, or else the content, as they are, and its AlgorithmIdentifier is
// that of the key, without parameters.

import (
	"crypto"
	"encoding/asn1"
	"encoding/binary"
	"strings"

	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/internal/pqkey"
	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/slhdsa"
	"recursiveai.org/go/onecrypto/xmss"
)

// pqAlgorithm returns the algorithm of a post-quantum signature key, and nil
// for any other key.
func pqAlgorithm(pub crypto.PublicKey) *pqkey.Algorithm {
	if a, _, ok := pqkey.Encode(pub); ok && a.Signs {
		return a
	}
	return nil
}

// pqSignatureOID reports whether oid names a post-quantum signature.
func pqSignatureOID(oid asn1.ObjectIdentifier) bool {
	a := pqkey.ByOID(oid)
	return a != nil && a.Signs
}

// pqDigest says which message digest goes with a post-quantum key: the one
// written by default, the fewest octets one may have where there are signed
// attributes, and whether no other than the default will do.
func pqDigest(a *pqkey.Algorithm, pub crypto.PublicKey) (def crypto.Hash, least int, only bool) {
	switch p := a.Params.(type) {
	case *mldsa.Parameters:
		// RFC 9882 3.3, Table 1: as strong as the parameter set.
		switch {
		case strings.HasSuffix(p.String(), "44"):
			return crypto.SHA512, 32, false
		case strings.HasSuffix(p.String(), "65"):
			return crypto.SHA512, 48, false
		}
		return crypto.SHA512, 64, false
	case slhdsa.ParameterSet:
		// RFC 9814 4: the hash of the tree, or one twice as long as its n.
		name := p.String()
		shake := strings.Contains(name, "SHAKE")
		switch {
		case strings.Contains(name, "128") && shake:
			return hashSHAKE128, 32, false
		case strings.Contains(name, "128"):
			return crypto.SHA256, 32, false
		}
		least = 48
		if strings.Contains(name, "256") && !strings.Contains(name, "SHA2-192") && !strings.Contains(name, "SHAKE-192") {
			least = 64
		}
		if shake {
			return hashSHAKE256, least, false
		}
		return crypto.SHA512, least, false
	case composite.SignatureAlgorithm:
		// draft-ietf-lamps-cms-composite-sigs 3.1: the pre-hash of the
		// algorithm and no other.
		h := p.PreHash()
		if h == 0 {
			h = hashSHAKE256
		}
		return h, hashSize(h), true
	}
	// RFC 9708 4: the hash of the HSS tree. A SHAKE typecode of the first
	// level's LMS parameters (RFC 9858 3) starts at 15.
	if k, ok := pub.(lms.HSSPublicKey); ok && len(k) >= 8 && binary.BigEndian.Uint32(k[4:]) >= 15 {
		return hashSHAKE256, 32, false
	}
	return crypto.SHA256, 32, false
}

// verifyPQ checks a post-quantum signature over message, with an empty
// context.
func verifyPQ(pub crypto.PublicKey, message, signature []byte) bool {
	switch pub := pub.(type) {
	case *mldsa.PublicKey:
		return mldsa.Verify(pub, message, signature, nil) == nil
	case *slhdsa.PublicKey:
		return slhdsa.Verify(pub, message, signature, nil) == nil
	case *composite.PublicKey:
		return composite.Verify(pub, message, signature, nil) == nil
	case lms.HSSPublicKey:
		return lms.VerifyHSS(pub, message, signature) == nil
	case xmss.PublicKey:
		return xmss.Verify(pub, message, signature) == nil
	case xmss.MTPublicKey:
		return xmss.VerifyMT(pub, message, signature) == nil
	}
	return false
}
