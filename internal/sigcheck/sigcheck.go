// Package sigcheck checks a signature against a public key, taking what the key
// signed in the form a crypto.Signer is given it. Keys held elsewhere check
// with it what their holder returns.
package sigcheck

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/slhdsa"
	"recursiveai.org/go/onecrypto/xmss"
)

// Verify reports whether sig is a signature by pub over input under opts. For
// RSA and ECDSA input is the digest of opts.HashFunc, and an ECDSA signature
// is in DER; for the other algorithms input is the message (or, with
// mldsa.Options.Mu, the message representative).
func Verify(pub crypto.PublicKey, input, sig []byte, opts crypto.SignerOpts) bool {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		h := opts.HashFunc()
		if h == 0 || len(input) != h.Size() {
			return false
		}
		if pss, ok := opts.(*rsa.PSSOptions); ok {
			return rsa.VerifyPSS(k, h, input, sig, &rsa.PSSOptions{SaltLength: pss.SaltLength, Hash: h}) == nil
		}
		return rsa.VerifyPKCS1v15(k, h, input, sig) == nil
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, input, sig)
	case *brainpool.PublicKey:
		return brainpool.VerifyASN1(k, input, sig)
	case ed25519.PublicKey:
		o, _ := opts.(*ed25519.Options)
		if o == nil {
			o = &ed25519.Options{}
		}
		return len(k) == ed25519.PublicKeySize && ed25519.VerifyWithOptions(k, input, sig, o) == nil
	case ed448.PublicKey:
		o, _ := opts.(*ed448.Options)
		return ed448.VerifyWithOptions(k, input, sig, o) == nil
	case *mldsa.PublicKey:
		o, _ := opts.(*mldsa.Options)
		return mldsa.Verify(k, input, sig, o) == nil
	case *slhdsa.PublicKey:
		o, _ := opts.(*slhdsa.Options)
		return slhdsa.Verify(k, input, sig, o) == nil
	case *composite.PublicKey:
		o, _ := opts.(*composite.Options)
		return composite.Verify(k, input, sig, o) == nil
	case lms.PublicKey:
		return lms.Verify(k, input, sig) == nil
	case lms.HSSPublicKey:
		return lms.VerifyHSS(k, input, sig) == nil
	case xmss.PublicKey:
		return xmss.Verify(k, input, sig) == nil
	case xmss.MTPublicKey:
		return xmss.VerifyMT(k, input, sig) == nil
	}
	return false
}

// OrderSize returns the length of r and of s in the fixed-length form of an
// ECDSA signature by pub, or 0 if pub is not an ECDSA key.
func OrderSize(pub crypto.PublicKey) int {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return (k.Curve.Params().N.BitLen() + 7) / 8
	case *brainpool.PublicKey:
		// The orders of these curves are as long as their fields.
		return (len(k.Bytes()) - 1) / 2
	}
	return 0
}

// Fixed converts an ECDSA signature in DER to r and s of size octets each.
func Fixed(sig []byte, size int) ([]byte, bool) {
	if size <= 0 || len(sig) > 2*size+16 {
		return nil, false
	}
	e, err := der.Options{MaxDepth: 2, MaxElements: 4}.Decode(sig)
	if err != nil || !e.IsUniversal(der.TagSequence) {
		return nil, false
	}
	parts, err := e.ChildrenMax(2)
	if err != nil || len(parts) != 2 {
		return nil, false
	}
	out := make([]byte, 2*size)
	for i, p := range parts {
		if !p.IsUniversal(der.TagInteger) {
			return nil, false
		}
		v, err := p.Unsigned()
		if err != nil || len(v) > size {
			return nil, false
		}
		copy(out[(i+1)*size-len(v):], v)
	}
	return out, true
}

// DER converts r and s, each of any length, to the DER form of an ECDSA
// signature. Both are unsigned and big-endian, and of at most 100 octets.
func DER(r, s []byte) []byte {
	integer := func(v []byte) []byte {
		for len(v) > 1 && v[0] == 0 {
			v = v[1:]
		}
		if len(v) == 0 {
			v = []byte{0}
		}
		if v[0]&0x80 != 0 {
			v = append([]byte{0}, v...)
		}
		return append([]byte{2, byte(len(v))}, v...)
	}
	body := append(integer(r), integer(s)...)
	if len(body) < 0x80 {
		return append([]byte{0x30, byte(len(body))}, body...)
	}
	return append([]byte{0x30, 0x81, byte(len(body))}, body...)
}
