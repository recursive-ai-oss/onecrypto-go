package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"io"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/pqkey"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// Signer is one signer of a new SignedData.
type Signer struct {
	// Certificate is the signer's certificate. It or PKIXCertificate is
	// required, and setting both gives an error matching onecrypto.ErrFormat.
	Certificate *x509.Certificate
	// PKIXCertificate is the certificate in the form that also holds keys
	// crypto/x509 cannot, such as Brainpool, Ed448 and the post-quantum keys.
	PKIXCertificate *pkix.Certificate
	// Key signs. It may be a key held in memory, a hardware token or a remote
	// service. It may be nil only for [Prepare]. Every signature it returns is
	// checked against the certificate before a message is completed.
	Key crypto.Signer
	// Chain holds further certificates to carry in the message.
	Chain []*x509.Certificate
	// PKIXChain is Chain in the form of PKIXCertificate. Setting both gives an
	// error matching onecrypto.ErrFormat.
	PKIXChain []*pkix.Certificate
	// Hash is the digest algorithm. Zero means [DefaultDigest] of the key.
	// SHA-1 and MD5 are never written.
	Hash crypto.Hash
	// PSS selects RSASSA-PSS, with a salt as long as the digest, instead of
	// PKCS #1 v1.5 for an RSA key. A certificate with an id-RSASSA-PSS key
	// gets RSASSA-PSS without it, within the parameters of the key.
	PSS bool
	// SubjectKeyID identifies the signer by subject key identifier instead of
	// issuer and serial number.
	SubjectKeyID bool
	// SignedAttributes are added to the signed attributes, each value in DER,
	// for example SMIMECapabilities or the encryption key preference. The attributes the
	// library writes itself (content type, message digest, signing time,
	// signing certificate, algorithm protection) may not be given.
	SignedAttributes []Attribute
	// UnsignedAttributes are added outside the signature.
	UnsignedAttributes []Attribute
	// NoSignedAttributes signs the content directly. It is allowed only for
	// content of type id-data.
	NoSignedAttributes bool
	// SigningCertificate is the form of the signed attribute naming the
	// certificate. The zero value is SigningCertificateV2.
	SigningCertificate SigningCertificate
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Signer) String() string { return "cms.Signer" }

// GoString does the same for %#v.
func (v Signer) GoString() string { return v.String() }

// SigningCertificate is the form of the attribute that binds a signature to
// the signer's certificate, so that another certificate for the same key
// cannot be put in its place.
type SigningCertificate uint8

// The forms of the signing-certificate attribute.
const (
	// SigningCertificateV2 is the attribute of RFC 5035, with SHA-256.
	SigningCertificateV2 SigningCertificate = iota
	// SigningCertificateV1 is the attribute of RFC 2634, whose hash is
	// SHA-1. Use it only for readers that know nothing newer.
	SigningCertificateV1
	// SigningCertificateNone leaves the attribute out: nothing signed then
	// says which certificate the signer meant.
	SigningCertificateNone
)

// DefaultDigest returns the digest algorithm used for a public key when
// Signer.Digest is zero: SHA-256 for RSA, P-224 and P-256, SHA-384 for P-384,
// SHA-512 for P-521 and Ed25519 (RFC 8419), and SHA-256, SHA-384 or SHA-512
// for brainpoolP256r1, P384r1 and P512r1.
//
// Post-quantum keys: SHA-512 for ML-DSA (RFC 9882), the hash of the tree for
// SLH-DSA with SHA-2 (SHA-256, or SHA-512 for the larger sets; RFC 9814), the
// pre-hash of a composite, and SHA-256 or SHAKE256 for HSS and XMSS. Where the
// digest is SHAKE (SLH-DSA with SHAKE, some composites and HSS keys) it
// returns zero and no error.
//
// For Ed448 it returns zero and no error: its digest is SHAKE256 with 64
// octets of output (RFC 8419 2.3), which crypto.Hash has no value for.
func DefaultDigest(pub crypto.PublicKey) (crypto.Hash, error) {
	if a := pqAlgorithm(pub); a != nil {
		h, _, _ := pqDigest(a, pub)
		return publicHash(h), nil
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return crypto.SHA256, nil
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P224(), elliptic.P256():
			return crypto.SHA256, nil
		case elliptic.P384():
			return crypto.SHA384, nil
		case elliptic.P521():
			return crypto.SHA512, nil
		}
	case ed25519.PublicKey:
		return crypto.SHA512, nil
	case ed448.PublicKey:
		return 0, nil
	case *brainpool.PublicKey:
		switch k.Curve().Size() {
		case 32:
			return crypto.SHA256, nil
		case 48:
			return crypto.SHA384, nil
		case 64:
			return crypto.SHA512, nil
		}
	}
	return 0, unsupported("signing key type")
}

// DigestAlgorithm returns the digest algorithm [Sign] uses for this signer, so
// that a caller can announce it before signing, as the micalg parameter of
// S/MIME does (see [MICAlg]). It fails for a combination Sign refuses: a
// digest other than SHA-512 with Ed25519, SHA-1 or MD5, a key that does not
// belong to the certificate. A policy can still make Sign fail; it never makes
// Sign use another digest.
func (s Signer) DigestAlgorithm() (crypto.Hash, error) {
	_, scheme, err := s.scheme()
	return publicHash(scheme.hash), err
}

// writableDigest reports whether new signatures may use h.
func writableDigest(h crypto.Hash) bool {
	switch h {
	case crypto.SHA224, crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA3_256, crypto.SHA3_384, crypto.SHA3_512:
		return true
	}
	return false
}

// certificate returns the signer's certificate.
func (s Signer) certificate() (*pkix.Certificate, error) {
	if s.Certificate != nil && len(s.Certificate.Raw) == 0 {
		return nil, errs.New(errs.ErrWrongKey, "cms: signer without a certificate")
	}
	c, err := certificateOf(s.Certificate, s.PKIXCertificate)
	if c == nil && err == nil {
		err = errs.New(errs.ErrWrongKey, "cms: signer without a certificate")
	}
	return c, err
}

// chain returns the encodings of the signer's certificate and chain.
func (s Signer) chain() ([][]byte, error) {
	if len(s.Chain) > 0 && len(s.PKIXChain) > 0 {
		return nil, errBothForms
	}
	c, err := s.certificate()
	if err != nil {
		return nil, err
	}
	out := [][]byte{c.Raw}
	for _, c := range s.Chain {
		if c == nil || len(c.Raw) == 0 {
			return nil, malformed("certificate")
		}
		out = append(out, c.Raw)
	}
	for _, c := range s.PKIXChain {
		p, err := reparsed(c)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Raw)
	}
	return out, nil
}

// scheme decides how this signer signs. Everything that writes or announces an
// algorithm takes it from here.
func (s Signer) scheme() (signerKey, scheme, error) {
	var none scheme
	c, err := s.certificate()
	if err != nil {
		return signerKey{}, none, err
	}
	key, err := certificateKey(c)
	if err != nil {
		return key, none, err
	}
	if s.Key != nil {
		k, ok := s.Key.Public().(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !k.Equal(key.pub) {
			return key, none, errs.New(errs.ErrWrongKey, "cms: the key does not belong to the certificate")
		}
	}
	if a := pqAlgorithm(key.pub); a != nil {
		out, err := s.pqScheme(a, key.pub)
		return key, out, err
	}
	digest, err := DefaultDigest(key.pub)
	if err != nil {
		return key, none, err
	}
	if key.restriction != nil {
		digest = key.restriction.hash
	}
	if s.Hash != 0 {
		digest = s.Hash
	}
	_, ed := key.pub.(ed25519.PublicKey)
	_, long := key.pub.(ed448.PublicKey)
	if long && s.Hash == 0 {
		digest = hashSHAKE256
	}
	switch {
	case long && s.Hash != 0:
		return key, none, unsupported("a digest other than SHAKE256 with Ed448: leave Signer.Digest zero")
	case ed && digest != crypto.SHA512:
		return key, none, unsupported("a digest other than SHA-512 with Ed25519")
	case !long && !writableDigest(digest):
		return key, none, errs.New(errs.ErrPolicy, "cms: digest algorithm not allowed for new signatures")
	}

	out := scheme{hash: digest}
	switch pub := key.pub.(type) {
	case ed25519.PublicKey:
		out.kind = kindEd25519
	case ed448.PublicKey:
		out.kind = kindEd448
	case *ecdsa.PublicKey, *brainpool.PublicKey:
		out.kind = kindECDSA
	case *rsa.PublicKey:
		out.kind = kindRSA
		if s.PSS || key.pssOnly {
			out.kind, out.mgf, out.salt = kindPSS, digest, digest.Size()
			if r := key.restriction; r != nil {
				out.salt = max(out.salt, r.salt)
				switch {
				case r.hash != digest:
					return key, none, errs.New(errs.ErrWrongKey, "cms: the certificate key does not allow this digest algorithm")
				case r.mgf != digest:
					return key, none, unsupported("an RSASSA-PSS key with two hash algorithms")
				}
			}
			if out.salt > pub.Size()-digest.Size()-2 {
				return key, none, errs.New(errs.ErrWrongKey, "cms: the RSA key is too small for this digest and salt")
			}
		}
	}
	if s.PSS && out.kind != kindPSS {
		return key, none, unsupported("RSASSA-PSS with a key that is not RSA")
	}
	return key, out, nil
}

// pqScheme is scheme for a post-quantum key.
func (s Signer) pqScheme(a *pqkey.Algorithm, pub crypto.PublicKey) (scheme, error) {
	digest, least, only := pqDigest(a, pub)
	switch {
	case s.PSS:
		return scheme{}, unsupported("RSASSA-PSS with a key that is not RSA")
	case s.Hash == 0 || s.Hash == digest:
	case only:
		return scheme{}, unsupported("another digest than the pre-hash of the composite algorithm")
	case !writableDigest(s.Hash) || s.Hash.Size() < least:
		return scheme{}, errs.New(errs.ErrPolicy, "cms: digest algorithm not allowed for this key")
	default:
		digest = s.Hash
	}
	return scheme{kind: kindPQ, hash: digest, oid: a.OID}, nil
}

// MICAlg returns the value of the micalg parameter of a multipart/signed
// message with these signers (RFC 8551 3.5.3.2), for example "sha-256".
func MICAlg(signers ...Signer) (string, error) {
	var names []string
	seen := map[crypto.Hash]bool{}
	for _, s := range signers {
		h, err := s.DigestAlgorithm()
		if err != nil {
			return "", err
		}
		if !seen[h] {
			seen[h] = true
			// RFC 8551 3.5.3.2 has no name for SHAKE256.
			name := "unknown"
			if h != 0 {
				name = strings.ToLower(h.String())
			}
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return "", ErrNoSigners
	}
	return strings.Join(names, ","), nil
}

// The attributes only the library may write (RFC 5652 11).
var reservedAttributes = []asn1.ObjectIdentifier{
	OIDAttributeContentType, OIDAttributeMessageDigest, OIDAttributeSigningTime, OIDAttributeCountersignature,
	OIDAttributeSigningCertificate, OIDAttributeSigningCertificateV2, OIDAttributeAlgorithmProtection,
}

func checkExtraAttributes(attrs []Attribute, signed bool) error {
	seen := map[string]bool{}
	for _, a := range attrs {
		for _, r := range reservedAttributes {
			// A countersignature is an unsigned attribute a caller may add.
			if a.Type.Equal(r) && (signed || !r.Equal(OIDAttributeCountersignature)) {
				return errs.New(errs.ErrFormat, "cms: attribute "+a.Type.String()+" is written by the library and may not be given")
			}
		}
		if seen[a.Type.String()] {
			return errs.New(errs.ErrFormat, "cms: attribute "+a.Type.String()+" is given twice")
		}
		seen[a.Type.String()] = true
		if len(a.Values) == 0 {
			return errs.New(errs.ErrFormat, "cms: attribute without a value")
		}
		for _, v := range a.Values {
			if _, err := (der.Options{DER: true}).Decode(v); err != nil {
				return errs.Wrap(errs.ErrFormat, "cms: attribute "+a.Type.String()+": a value is not DER", err)
			}
		}
	}
	return nil
}

func checkSigner(s Signer) error {
	if s.SigningCertificate > SigningCertificateNone {
		return errs.New(errs.ErrFormat, "cms: unknown signing-certificate form")
	}
	if s.NoSignedAttributes && len(s.SignedAttributes) > 0 {
		return errs.New(errs.ErrFormat, "cms: signed attributes given with NoSignedAttributes")
	}
	if err := checkExtraAttributes(s.SignedAttributes, true); err != nil {
		return err
	}
	return checkExtraAttributes(s.UnsignedAttributes, false)
}

// SignOptions controls signing. A nil *SignOptions is the zero value.
type SignOptions struct {
	// Detached leaves the content out of the message, as multipart/signed
	// does.
	Detached bool
	// ContentType is the type of the content. Empty means id-data.
	ContentType asn1.ObjectIdentifier
	// Certificates are carried in addition to the signers' own and chains.
	Certificates []*x509.Certificate
	// PKIXCertificates is Certificates in the form that also holds keys
	// crypto/x509 cannot; set one of the two.
	PKIXCertificates []*pkix.Certificate
	// CRLs are encoded certificate lists to carry.
	CRLs [][]byte
	// NoCertificates carries no certificate at all. A reader then needs the
	// signers' certificates from elsewhere.
	NoCertificates bool
	// SigningTime is written as the signing-time attribute. Zero means now.
	SigningTime time.Time
	// NoSigningTime leaves the attribute out.
	NoSigningTime bool
	// Policy judges algorithms and keys. Nil means policy.Standard.
	Policy *policy.Policy
	// Rand replaces crypto/rand in tests. It must not be set otherwise. Recent
	// Go versions may ignore it.
	Rand io.Reader
}

// Sign signs content and writes the SignedData to w without holding the
// content in memory. A detached message is DER. A message that carries its
// content is written with indefinite lengths (BER), because its size is not
// known when it starts; use [SignBytes] for DER.
//
// Every signer must have a Key. Nothing is written when a signer, an option or
// the policy is at fault. When an error comes after writing has started (from
// content, w or a key), what was written is an unfinished message that no
// reader accepts; discard it.
//
// The signers of a message form a SET, which DER orders by encoding: the
// order of [Result].Signers is not the order of signers.
//
// Ed25519 and Ed448 without signed attributes sign the content itself and
// need all of it: Sign returns an error matching onecrypto.ErrUnsupported, use
// [SignBytes]. A signer without signed attributes is also refused, with an
// error matching onecrypto.ErrFormat, when the content is itself a set of
// signed attributes, since the message would be refused on verification.
func Sign(w io.Writer, content io.Reader, signers []Signer, opts *SignOptions) error {
	p, err := newPlan(signers, opts, true)
	if err != nil {
		return err
	}
	if p.needsContent() {
		return unsupported("EdDSA without signed attributes over a stream")
	}
	if p.detached {
		if err := p.read(io.Discard, content); err != nil {
			return err
		}
		signatures, err := p.sign(signers, nil)
		if err != nil {
			return err
		}
		msg, err := p.encode(signatures, nil)
		if err != nil {
			return err
		}
		_, err = w.Write(msg)
		return err
	}
	return p.stream(w, func(dst io.Writer) ([][]byte, error) {
		if err := p.read(dst, content); err != nil {
			return nil, err
		}
		return p.sign(signers, nil)
	})
}

// SignBytes signs content and returns a DER SignedData, which carries the
// content unless SignOptions.Detached is set. See [Sign].
func SignBytes(content []byte, signers []Signer, opts *SignOptions) ([]byte, error) {
	p, err := newPlan(signers, opts, true)
	if err != nil {
		return nil, err
	}
	if err := p.read(io.Discard, bytes.NewReader(content)); err != nil {
		return nil, err
	}
	if content == nil {
		content = []byte{}
	}
	signatures, err := p.sign(signers, content)
	if err != nil {
		return nil, err
	}
	if p.detached {
		content = nil
	}
	return p.encode(signatures, content)
}
