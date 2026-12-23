package pkix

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
	"math/bits"
	"time"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/pqkey"
	"recursiveai.org/go/onecrypto/internal/rsapss"
	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/slhdsa"
	"recursiveai.org/go/onecrypto/xmss"
)

var (
	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAOAEP       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}
	oidMGF1          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidRSAPSS        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidEd25519       = asn1.ObjectIdentifier{1, 3, 101, 112}
)

type signatureKind uint8

const (
	kindRSA signatureKind = iota + 1
	kindPSS
	kindECDSA
	kindEd25519
	kindEd448
	// kindPostQuantum is the algorithms of package pqkey: the message is
	// signed whole and the key and the signature have one identifier.
	kindPostQuantum
)

// signatureAlgorithms lists the signature algorithms of certificates, requests,
// revocation lists and OCSP messages, other than RSASSA-PSS, whose parameters
// carry the hash. A new algorithm is added here, in scheme.check and in
// PublicKeyInfo.Verify's key handling.
var signatureAlgorithms = []struct {
	oid  asn1.ObjectIdentifier
	kind signatureKind
	hash crypto.Hash
}{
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

var hashOIDs = []struct {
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

// scheme is how one signature is made. mgf and salt are for RSASSA-PSS only.
type scheme struct {
	kind signatureKind
	hash crypto.Hash
	mgf  crypto.Hash
	salt int
	oid  asn1.ObjectIdentifier // kindPostQuantum only
}

func schemeOf(a AlgorithmIdentifier) (scheme, error) {
	if a.Algorithm.Equal(oidRSAPSS) {
		return pssParameters(a.Parameters)
	}
	for _, s := range signatureAlgorithms {
		if !s.oid.Equal(a.Algorithm) {
			continue
		}
		// RFC 4055 5 has a NULL for RSA, which readers also find absent; the
		// others have no parameters (RFC 5758 3, RFC 8410 3).
		if a.Parameters != nil && (s.kind != kindRSA || !a.HasNullOrNoParameters()) {
			return scheme{}, malformed("signature algorithm parameters")
		}
		return scheme{kind: s.kind, hash: s.hash}, nil
	}
	if pq := pqkey.ByOID(a.Algorithm); pq != nil && pq.Signs {
		// RFC 9881 2, RFC 9909 3, RFC 9802 4: the parameters are absent.
		if a.Parameters != nil {
			return scheme{}, malformed("signature algorithm parameters")
		}
		return scheme{kind: kindPostQuantum, oid: pq.OID}, nil
	}
	return scheme{}, errs.New(errs.ErrUnsupported, "pkix: signature algorithm "+a.Algorithm.String()+" not supported")
}

func hashOf(a AlgorithmIdentifier) (crypto.Hash, bool) {
	if !a.HasNullOrNoParameters() {
		return 0, false
	}
	for _, h := range hashOIDs {
		if h.oid.Equal(a.Algorithm) {
			return h.hash, true
		}
	}
	return 0, false
}

// pssParameters reads RSASSA-PSS-params (RFC 4055 3.1).
func pssParameters(params []byte) (scheme, error) {
	const what = "RSASSA-PSS parameters"
	e, err := decode(params, what)
	if err != nil {
		return scheme{}, err
	}
	f, err := sequence(e, 0, 4, what)
	if err != nil {
		return scheme{}, err
	}
	unsupported := errs.New(errs.ErrUnsupported, "pkix: RSASSA-PSS hash or mask function not supported")
	// Defaults: SHA-1, MGF1 with SHA-1, 20 octets of salt.
	s := scheme{kind: kindPSS, hash: crypto.SHA1, mgf: crypto.SHA1, salt: 20}
	err = tagged(f, what, func(f der.Element) error {
		v, err := f.Explicit()
		if err != nil {
			return derError(what, err)
		}
		switch f.Tag {
		case 0, 1:
			a, err := ParseAlgorithmIdentifier(v)
			if err != nil {
				return err
			}
			if f.Tag == 1 {
				if !a.Algorithm.Equal(oidMGF1) {
					return unsupported
				}
				inner, err := decode(a.Parameters, what)
				if err != nil {
					return err
				}
				if a, err = ParseAlgorithmIdentifier(inner); err != nil {
					return err
				}
			}
			h, ok := hashOf(a)
			if !ok {
				return unsupported
			}
			if f.Tag == 0 {
				s.hash = h
			} else {
				s.mgf = h
			}
		case 2:
			n, err := smallInt(v, what)
			// No modulus read here has room for a longer salt.
			if !v.IsUniversal(der.TagInteger) || err != nil || n > 1<<16 {
				return malformed(what)
			}
			s.salt = n
		case 3:
			if n, err := v.Int64(); !v.IsUniversal(der.TagInteger) || err != nil || n != 1 {
				return malformed(what)
			}
		default:
			return malformed(what)
		}
		return nil
	})
	return s, err
}

// VerifyOptions says how a signature is judged. A nil *VerifyOptions is the
// zero value: the Standard policy, at the present time.
type VerifyOptions struct {
	// Policy refuses weak algorithms and keys. Nil means policy.Standard.
	Policy *policy.Policy
	// Time is when the algorithms are judged. Zero means now.
	Time time.Time
	// PKI judges the algorithms as those of a certificate authority
	// (policy.UseVerifyPKI), for a signature on a certificate or on revocation
	// data: policy.Standard then rejects SHA-1 from 2017 on. Without it, SHA-1
	// is judged as on any existing data, which policy.Standard flags and still
	// accepts.
	PKI bool
}

// SignatureInfo describes a signature that verified.
type SignatureInfo struct {
	// Algorithm is the signature algorithm.
	Algorithm asn1.ObjectIdentifier
	// Hash is 0 for Ed25519, Ed448 and the post-quantum algorithms.
	Hash crypto.Hash
	// Flagged holds what the policy allows but considers weak; report it.
	Flagged []policy.Decision
}

// Verify checks a signature over signed under this key: that of a certificate,
// request, revocation list or OCSP message. signed must be the received octets.
//
// The error matches onecrypto.ErrTampered when the signature is wrong,
// onecrypto.ErrWrongKey when the key cannot have made a signature of this
// algorithm, onecrypto.ErrUnsupported for an algorithm or key this module
// cannot use, onecrypto.ErrFormat for malformed parameters or keys, and
// onecrypto.ErrPolicy when the signature is correct but the policy refuses the
// hash or the key.
//
// A nil error says only that the holder of the private key signed these octets.
// It makes no statement about who that is.
func (p PublicKeyInfo) Verify(alg AlgorithmIdentifier, signed, signature []byte, opts *VerifyOptions) (SignatureInfo, error) {
	none := SignatureInfo{}
	var o VerifyOptions
	if opts != nil {
		o = *opts
	}
	use := policy.UseVerify
	if o.PKI {
		use = policy.UseVerifyPKI
	}
	s, err := schemeOf(alg)
	if err != nil {
		return none, err
	}
	key, err := p.signingKey(s)
	if err != nil {
		return none, err
	}
	// The policy bounds the size of an RSA key before work is done with it.
	decision := o.Policy.CheckKey(key, use, o.Time)
	if err := decision.Err(); err != nil {
		return none, err
	}
	info := SignatureInfo{Algorithm: alg.Algorithm, Hash: s.hash}
	if decision.Verdict == policy.Flagged {
		info.Flagged = append(info.Flagged, decision)
	}
	ok, err := s.check(key, signed, signature)
	if err != nil {
		return none, err
	}
	if !ok {
		return none, errs.New(errs.ErrTampered, "pkix: signature does not verify")
	}
	hashes := []crypto.Hash{s.hash}
	if s.mgf != s.hash {
		hashes = append(hashes, s.mgf)
	}
	for _, h := range hashes {
		if h == 0 {
			continue
		}
		d := o.Policy.Check(policy.HashAlgorithm(h), use, o.Time)
		if err := d.Err(); err != nil {
			return none, err
		}
		if d.Verdict == policy.Flagged {
			info.Flagged = append(info.Flagged, d)
		}
	}
	return info, nil
}

// rsaPublicKey reads an RSAPublicKey (RFC 8017 A.1.1), which has one encoding:
// the DER of the modulus and exponent and nothing else. Another would give one
// key two hashes, by which OCSP and key identifiers name it.
func rsaPublicKey(data []byte) (*rsa.PublicKey, error) {
	k, err := x509.ParsePKCS1PublicKey(data)
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkix: malformed RSA public key", err)
	}
	if !bytes.Equal(rsaKeyDER(k), data) {
		return nil, errs.New(errs.ErrFormat, "pkix: RSA public key not in DER")
	}
	return k, nil
}

// rsaKeyDER is the DER of RSAPublicKey (RFC 8017 A.1.1), what
// x509.MarshalPKCS1PublicKey returns, for a key with a positive modulus and
// exponent.
func rsaKeyDER(k *rsa.PublicKey) []byte {
	// An INTEGER is one octet longer than the magnitude needs when its top bit
	// would read as a sign: BitLen/8+1 octets either way (X.690 8.3).
	n, e := k.N.BitLen()/8+1, bits.Len(uint(k.E))/8+1
	body := 1 + lengthSize(n) + n + 1 + lengthSize(e) + e
	out := make([]byte, 0, 1+lengthSize(body)+body)
	out = appendHeader(out, 0x30, body)
	out = appendHeader(out, 0x02, n)
	out = out[:len(out)+n]
	k.N.FillBytes(out[len(out)-n:])
	out = appendHeader(out, 0x02, e)
	for i := e - 1; i >= 0; i-- {
		out = append(out, byte(uint64(k.E)>>(8*i)))
	}
	return out
}

// lengthSize is the number of octets of a definite length (X.690 8.1.3).
func lengthSize(n int) int {
	if n < 0x80 {
		return 1
	}
	return 1 + (bits.Len(uint(n))+7)/8
}

func appendHeader(out []byte, tag byte, n int) []byte {
	out = append(out, tag)
	if n < 0x80 {
		return append(out, byte(n))
	}
	octets := lengthSize(n) - 1
	out = append(out, 0x80|byte(octets))
	for i := octets - 1; i >= 0; i-- {
		out = append(out, byte(n>>(8*i)))
	}
	return out
}

// signingKey returns the key, if it may make signatures of the scheme.
func (p PublicKeyInfo) signingKey(s scheme) (crypto.PublicKey, error) {
	mismatch := func() error {
		return errs.New(errs.ErrWrongKey, "pkix: the key does not fit the signature algorithm")
	}
	if p.Algorithm.Algorithm.Equal(oidRSAPSS) {
		if s.kind != kindPSS {
			return nil, mismatch()
		}
		// RFC 4055 1.2: the key is an RSAPublicKey under its own identifier,
		// and its parameters restrict the signatures (3.3).
		key, err := rsaPublicKey(p.PublicKey)
		if err != nil {
			return nil, err
		}
		if p.Algorithm.Parameters != nil {
			r, err := pssParameters(p.Algorithm.Parameters)
			if err != nil {
				return nil, err
			}
			if s.hash != r.hash || s.mgf != r.mgf || s.salt < r.salt {
				return nil, mismatch()
			}
		}
		return key, nil
	}
	key, err := p.Key()
	if err != nil {
		return nil, err
	}
	var fits bool
	switch key.(type) {
	case *rsa.PublicKey:
		fits = s.kind == kindRSA || s.kind == kindPSS
	case *ecdsa.PublicKey, *brainpool.PublicKey:
		fits = s.kind == kindECDSA
	case ed25519.PublicKey:
		fits = s.kind == kindEd25519
	case ed448.PublicKey:
		fits = s.kind == kindEd448
	default:
		// One identifier for both, so a key signs with its parameter set only.
		fits = s.kind == kindPostQuantum && p.Algorithm.Algorithm.Equal(s.oid)
	}
	if !fits {
		return nil, mismatch()
	}
	return key, nil
}

// check verifies with a key that fits the scheme. Nothing here is secret.
func (s scheme) check(key crypto.PublicKey, signed, signature []byte) (bool, error) {
	message := signed
	if s.hash != 0 {
		if !s.hash.Available() {
			return false, errs.New(errs.ErrUnsupported, "pkix: hash not available")
		}
		message = digest(s.hash, signed)
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		if s.kind == kindPSS {
			return rsapss.Verify(k, s.hash, s.mgf, s.salt, message, signature), nil
		}
		return rsa.VerifyPKCS1v15(k, s.hash, message, signature) == nil, nil
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, message, signature), nil
	case *brainpool.PublicKey:
		return brainpool.VerifyASN1(k, message, signature), nil
	case ed25519.PublicKey:
		return ed25519.Verify(k, message, signature), nil
	case ed448.PublicKey:
		return ed448.Verify(k, message, signature), nil
	case *mldsa.PublicKey:
		return mldsa.Verify(k, message, signature, nil) == nil, nil
	case *slhdsa.PublicKey:
		return slhdsa.Verify(k, message, signature, nil) == nil, nil
	case *composite.PublicKey:
		return composite.Verify(k, message, signature, nil) == nil, nil
	case lms.HSSPublicKey:
		return lms.VerifyHSS(k, message, signature) == nil, nil
	case xmss.PublicKey:
		return xmss.Verify(k, message, signature) == nil, nil
	case xmss.MTPublicKey:
		return xmss.VerifyMT(k, message, signature) == nil, nil
	}
	return false, errs.New(errs.ErrUnsupported, "pkix: key type cannot verify")
}

// VerifySignature checks the certificate's signature under the issuer's key.
// It checks nothing else about the two certificates: not names, times, key
// usage or constraints.
func (c *Certificate) VerifySignature(issuer PublicKeyInfo, opts *VerifyOptions) (SignatureInfo, error) {
	return issuer.Verify(c.SignatureAlgorithm, c.RawTBS, c.Signature, opts)
}

// VerifySignature checks the list's signature under the issuer's key.
func (c *CRL) VerifySignature(issuer PublicKeyInfo, opts *VerifyOptions) (SignatureInfo, error) {
	return issuer.Verify(c.SignatureAlgorithm, c.RawTBS, c.Signature, opts)
}
