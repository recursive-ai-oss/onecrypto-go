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

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

// Signer is one signer of a new SignedData.
type Signer struct {
	// Certificate is the signer's certificate, required.
	Certificate *x509.Certificate
	// Key signs. It may be a key held in memory, a hardware token or a remote
	// service. It may be nil only for [Prepare].
	Key crypto.Signer
	// Chain holds further certificates to carry in the message.
	Chain []*x509.Certificate
	// Digest is the digest algorithm. Zero means [DefaultDigest] of the key.
	// SHA-1 and MD5 are never written.
	Digest crypto.Hash
	// PSS selects RSASSA-PSS instead of PKCS #1 v1.5 for an RSA key.
	PSS bool
	// SubjectKeyID identifies the signer by subject key identifier instead of
	// issuer and serial number.
	SubjectKeyID bool
	// SignedAttributes are added to the signed attributes, for example
	// SMIMECapabilities or the encryption key preference. The attributes the
	// library writes itself (content type, message digest, signing time,
	// signing certificate, algorithm protection) may not be given.
	SignedAttributes []Attribute
	// UnsignedAttributes are added outside the signature.
	UnsignedAttributes []Attribute
	// NoSignedAttributes signs the content directly. It is allowed only for
	// content of type id-data.
	NoSignedAttributes bool
}

// DefaultDigest returns the digest algorithm used for a public key when
// Signer.Digest is zero: SHA-256 for RSA and for P-256, SHA-384 for P-384,
// SHA-512 for P-521 and Ed25519 (RFC 8419).
func DefaultDigest(pub crypto.PublicKey) (crypto.Hash, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return crypto.SHA256, nil
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return crypto.SHA256, nil
		case elliptic.P384():
			return crypto.SHA384, nil
		case elliptic.P521():
			return crypto.SHA512, nil
		}
	case ed25519.PublicKey:
		return crypto.SHA512, nil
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
	if s.Certificate == nil {
		return 0, errs.New(errs.ErrWrongKey, "cms: signer without a certificate")
	}
	pub := s.Certificate.PublicKey
	if s.Key != nil {
		k, ok := s.Key.Public().(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !k.Equal(pub) {
			return 0, errs.New(errs.ErrWrongKey, "cms: the key does not belong to the certificate")
		}
	}
	def, err := DefaultDigest(pub)
	if err != nil {
		return 0, err
	}
	switch _, ed := pub.(ed25519.PublicKey); {
	case s.Digest == 0:
		return def, nil
	case ed && s.Digest != crypto.SHA512:
		return 0, unsupported("a digest other than SHA-512 with Ed25519")
	case s.Digest == crypto.SHA224 || s.Digest == crypto.SHA256 || s.Digest == crypto.SHA384 || s.Digest == crypto.SHA512:
		return s.Digest, nil
	}
	return 0, errs.New(errs.ErrPolicy, "cms: digest algorithm not allowed for new signatures")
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
			names = append(names, strings.ToLower(h.String()))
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
	}
	return nil
}

func checkSigners(signers []Signer) error {
	if len(signers) == 0 {
		return ErrNoSigners
	}
	for _, s := range signers {
		if _, err := s.DigestAlgorithm(); err != nil {
			return err
		}
		if s.NoSignedAttributes && len(s.SignedAttributes) > 0 {
			return errs.New(errs.ErrFormat, "cms: signed attributes given with NoSignedAttributes")
		}
		if err := checkExtraAttributes(s.SignedAttributes, true); err != nil {
			return err
		}
		if err := checkExtraAttributes(s.UnsignedAttributes, false); err != nil {
			return err
		}
	}
	return nil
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
	// CRLs are encoded certificate lists to carry.
	CRLs [][]byte
	// NoCertificates carries no certificate at all.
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
// Not implemented yet: it checks the signers and returns an error matching
// onecrypto.ErrUnsupported without writing.
func Sign(w io.Writer, content io.Reader, signers []Signer, opts *SignOptions) error {
	if err := checkSigners(signers); err != nil {
		return err
	}
	return notImplemented("signing")
}

// SignBytes signs content and returns a DER SignedData.
//
// Not implemented yet: see [Sign].
func SignBytes(content []byte, signers []Signer, opts *SignOptions) ([]byte, error) {
	var out bytes.Buffer
	//lint:ignore SA4023 Sign always fails until signing is implemented.
	if err := Sign(&out, bytes.NewReader(content), signers, opts); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ToBeSigned is what one signer of a [Prepared] message has to sign.
type ToBeSigned struct {
	// Data is the signed message: the DER signed attributes. Ed25519 signs
	// these octets.
	Data []byte
	// Hash and Digest are what RSA and ECDSA keys sign.
	Hash   crypto.Hash
	Digest []byte
}

// Prepared is a SignedData awaiting its signature values, for signing that
// happens elsewhere or later. It serializes with MarshalBinary.
type Prepared struct{}

// Prepare builds everything but the signatures. The signers need no Key.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported.
func Prepare(content io.Reader, signers []Signer, opts *SignOptions) (*Prepared, error) {
	if err := checkSigners(signers); err != nil {
		return nil, err
	}
	return nil, notImplemented("two-phase signing")
}

// ToBeSigned returns what each signer has to sign, in the order of the
// signers.
func (p *Prepared) ToBeSigned() []ToBeSigned { return nil }

// MarshalBinary serializes the state.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported.
func (p *Prepared) MarshalBinary() ([]byte, error) { return nil, notImplemented("two-phase signing") }

// UnmarshalBinary restores a state made by MarshalBinary.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported.
func (p *Prepared) UnmarshalBinary([]byte) error { return notImplemented("two-phase signing") }

// Complete writes the message with the given signatures, one for each signer.
// content is nil for a detached message.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported.
func (p *Prepared) Complete(w io.Writer, content io.Reader, signatures [][]byte) error {
	return notImplemented("two-phase signing")
}

// Countersign adds a countersignature (RFC 5652 11.4) to the signer with the
// given index and returns the new message.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported.
// Verification does not check countersignatures either.
func Countersign(msg []byte, index int, signer Signer, opts *SignOptions) ([]byte, error) {
	return nil, notImplemented("countersigning")
}
