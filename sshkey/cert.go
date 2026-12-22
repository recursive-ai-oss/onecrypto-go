package sshkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"math/big"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
)

const (
	certSuffix    = "-cert-v01@openssh.com"
	maxCertSize   = 64 << 10
	maxPrincipals = 1024
	maxCertNames  = 256
)

// The certificate types.
const (
	UserCertificate uint32 = 1
	HostCertificate uint32 = 2
)

// Option is one critical option or extension of a certificate.
type Option struct {
	Name string
	// Data is the content of the data field as it stands.
	Data []byte
}

// Certificate is an OpenSSH certificate. Parsing it verifies nothing.
type Certificate struct {
	// Type is the certificate's key type name and Blob its whole encoding.
	Type string
	Blob []byte
	// Key is the certified key.
	Key   *PublicKey
	Nonce []byte

	Serial uint64
	// CertType is UserCertificate or HostCertificate.
	CertType   uint32
	KeyID      string
	Principals []string
	// ValidAfter and ValidBefore are Unix seconds. The greatest uint64 as
	// ValidBefore means no end.
	ValidAfter, ValidBefore uint64
	CriticalOptions         []Option
	Extensions              []Option

	// SignatureKey is the key of the authority that signed.
	SignatureKey *PublicKey
	// SignatureAlgorithm and Signature are the two parts of the signature.
	SignatureAlgorithm string
	Signature          []byte
	// Comment comes from the line the certificate was read from.
	Comment string

	signed []byte
}

// ValidAt reports whether t lies in the validity period. It says nothing about
// the signature or the principals.
func (c *Certificate) ValidAt(t time.Time) bool {
	u := t.Unix()
	if u < 0 {
		return false
	}
	return uint64(u) >= c.ValidAfter && uint64(u) < c.ValidBefore
}

// ParseCertificate reads the wire encoding of an OpenSSH certificate.
func ParseCertificate(blob []byte) (*Certificate, error) {
	bad := malformed("certificate")
	if len(blob) > maxCertSize {
		return nil, errs.New(errs.ErrLimit, "sshkey: certificate too large")
	}
	blob = bytes.Clone(blob)
	r := NewReader(blob)
	typ, err := r.text()
	if err != nil {
		return nil, bad
	}
	plain, ok := strings.CutSuffix(typ, certSuffix)
	if !ok {
		return nil, unsupported("certificate type")
	}
	// The security key types keep their domain after the suffix.
	if strings.HasPrefix(plain, "sk-") {
		plain += "@openssh.com"
	}
	c := &Certificate{Type: typ, Blob: blob}
	if c.Nonce, err = r.Bytes(); err != nil {
		return nil, bad
	}
	start := len(blob) - r.Len()
	key, app, err := publicFields(r, plain)
	if err != nil {
		return nil, err
	}
	public := append(AppendString(nil, plain), blob[start:len(blob)-r.Len()]...)
	c.Key = &PublicKey{Type: plain, Blob: public, key: key, application: app}

	read := func() []byte {
		var b []byte
		if err == nil {
			b, err = r.Bytes()
		}
		return b
	}
	number := func() uint64 {
		var v uint64
		if err == nil {
			v, err = r.Uint64()
		}
		return v
	}
	c.Serial = number()
	if err == nil {
		c.CertType, err = r.Uint32()
	}
	c.KeyID = string(read())
	principals := read()
	c.ValidAfter, c.ValidBefore = number(), number()
	critical, extensions := read(), read()
	read() // reserved
	signer := read()
	if err != nil || c.CertType != UserCertificate && c.CertType != HostCertificate {
		return nil, bad
	}
	c.signed = blob[:len(blob)-r.Len()]
	signature := read()
	if err != nil || r.Len() != 0 {
		return nil, bad
	}
	for p := NewReader(principals); p.Len() > 0; {
		name, err := p.text()
		if err != nil || len(c.Principals) >= maxPrincipals {
			return nil, bad
		}
		c.Principals = append(c.Principals, name)
	}
	if c.CriticalOptions, err = options(critical); err != nil {
		return nil, err
	}
	if c.Extensions, err = options(extensions); err != nil {
		return nil, err
	}
	if c.SignatureKey, err = ParsePublicKey(signer); err != nil {
		return nil, err
	}
	s := NewReader(signature)
	if c.SignatureAlgorithm, err = s.text(); err != nil {
		return nil, bad
	}
	if c.Signature, err = s.Bytes(); err != nil {
		return nil, bad
	}
	// A security key signature has its flags and counter after the value.
	if s.Len() != 0 && !strings.HasPrefix(c.SignatureAlgorithm, "sk-") {
		return nil, bad
	}
	return c, nil
}

// options reads name and data pairs, which PROTOCOL.certkeys requires to be in
// lexical order, each name once.
func options(data []byte) ([]Option, error) {
	var out []Option
	for r := NewReader(data); r.Len() > 0; {
		name, err := r.text()
		if err != nil || len(out) >= maxCertNames || len(out) > 0 && name <= out[len(out)-1].Name {
			return nil, malformed("certificate options")
		}
		value, err := r.Bytes()
		if err != nil {
			return nil, malformed("certificate options")
		}
		out = append(out, Option{name, value})
	}
	return out, nil
}

// ParseAuthorizedCertificate reads a certificate from a line in the form of
// authorized_keys, as ssh-keygen writes to a -cert.pub file.
func ParseAuthorizedCertificate(line []byte) (*Certificate, error) {
	_, _, blob, comment, err := splitLine(line)
	if err != nil {
		return nil, err
	}
	c, err := ParseCertificate(blob)
	if err != nil {
		return nil, err
	}
	c.Comment = comment
	return c, nil
}

var errSignature = errs.New(errs.ErrTampered, "sshkey: certificate signature does not verify")

// VerifySignature checks the signature of the certificate with the key it
// names. A nil result does not mean the certificate is to be trusted: the
// caller decides whether SignatureKey is an authority it trusts, and checks
// the validity period, the type, the principals and the critical options.
//
// Ed25519, ECDSA and RSA with SHA-256 or SHA-512 signatures are verified. SHA-1
// ("ssh-rsa") and security key signatures give an error matching
// onecrypto.ErrUnsupported.
func (c *Certificate) VerifySignature() error {
	ca := c.SignatureKey
	if ca == nil || c.signed == nil {
		return errSignature
	}
	switch ca.Type {
	case KeyTypeSKED25519, KeyTypeSKECDSA:
		return unsupported("certificate signature by a security key")
	}
	var hash crypto.Hash
	switch a := c.SignatureAlgorithm; {
	case a == "rsa-sha2-256" && ca.Type == KeyTypeRSA:
		hash = crypto.SHA256
	case a == "rsa-sha2-512" && ca.Type == KeyTypeRSA:
		hash = crypto.SHA512
	case a == KeyTypeRSA && ca.Type == KeyTypeRSA:
		return unsupported("certificate signature with SHA-1")
	case a == ca.Type && ca.Type != KeyTypeRSA:
	default:
		return errSignature
	}
	switch k := ca.key.(type) {
	case *rsa.PublicKey:
		var digest []byte
		if hash == crypto.SHA256 {
			d := sha256.Sum256(c.signed)
			digest = d[:]
		} else {
			d := sha512.Sum512(c.signed)
			digest = d[:]
		}
		if rsa.VerifyPKCS1v15(k, hash, digest, c.Signature) != nil {
			return errSignature
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(k, c.signed, c.Signature) {
			return errSignature
		}
	case *ecdsa.PublicKey:
		r := NewReader(c.Signature)
		rb, err1 := r.Mpint()
		sb, err2 := r.Mpint()
		if err1 != nil || err2 != nil || r.Len() != 0 || len(rb) > 66 || len(sb) > 66 {
			return errSignature
		}
		var sig der.Builder
		sig.Sequence(func(b *der.Builder) {
			b.BigInt(new(big.Int).SetBytes(rb))
			b.BigInt(new(big.Int).SetBytes(sb))
		})
		encoded, err := sig.Bytes()
		if err != nil {
			return errSignature
		}
		// RFC 5656 6.2.1: the hash is chosen by the size of the curve.
		var digest []byte
		switch bits := k.Curve.Params().BitSize; {
		case bits <= 256:
			d := sha256.Sum256(c.signed)
			digest = d[:]
		case bits <= 384:
			d := sha512.Sum384(c.signed)
			digest = d[:]
		default:
			d := sha512.Sum512(c.signed)
			digest = d[:]
		}
		if !ecdsa.VerifyASN1(k, digest, encoded) {
			return errSignature
		}
	default:
		return errSignature
	}
	return nil
}
