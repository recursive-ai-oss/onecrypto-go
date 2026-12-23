package sshkey

import (
	"bytes"
	"crypto"
	"errors"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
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
	CertType uint32
	// KeyID is free text, not necessarily UTF-8.
	KeyID string
	// Principals are the user or host names the certificate is for.
	//
	// WARNING: an empty list does not mean nobody. It means the certificate is
	// valid for EVERY name (PROTOCOL.certkeys). A check that only looks for
	// unwanted entries passes such a certificate: require that the name you
	// expect is in the list, or decide explicitly what an empty list means.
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
	// signature is the whole signature field, which for a security key holds
	// more than Signature.
	signature []byte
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

// ParseCertificate reads the wire encoding of an OpenSSH certificate. See
// [ParseStrictCertificate] for one that is about to be relied on, whose rules
// also apply here to a certificate signed through WebAuthn. An empty list of
// principals means every name: see [Certificate.Principals].
func ParseCertificate(blob []byte) (*Certificate, error) {
	return parseCertificate(blob, parseOptions{})
}

// parseOptions says what a parse reads beyond ParseCertificate.
type parseOptions struct{ dsa bool }

func parseCertificate(blob []byte, o parseOptions) (*Certificate, error) {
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
	var key crypto.PublicKey
	var app string
	if plain == KeyTypeDSA && o.dsa {
		key, err = dsaPublic(r)
	} else {
		key, app, err = publicFields(r, plain)
	}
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
	if c.SignatureKey, err = parseSigner(signer, o); err != nil {
		return nil, err
	}
	c.signature = signature
	s := NewReader(signature)
	if c.SignatureAlgorithm, err = s.text(); err != nil {
		return nil, bad
	}
	if c.Signature, err = s.Bytes(); err != nil {
		return nil, bad
	}
	// A security key signature has its flags and counter after the value.
	if s.Len() != 0 && !strings.HasPrefix(c.SignatureAlgorithm, "sk-") &&
		c.SignatureAlgorithm != SignatureWebAuthn {
		return nil, bad
	}
	// A WebAuthn signature is read only on a certificate that passes the strict
	// rules.
	if c.SignatureAlgorithm == SignatureWebAuthn {
		if err := c.checkStrict(); err != nil {
			return nil, err
		}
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
// the validity period, the type, the principals (an empty list means every
// name), the critical options and whether it is revoked ([RevocationList]).
//
// The algorithms of [SignatureAlgorithms] are verified, those of security keys
// included, without requiring that a security key was touched;
// [Certificate.VerifySignatureUnder] tells. policy.Standard judges the key of
// the authority at the present time.
//
// The certificate is also held to the rules of [ParseStrictCertificate]: at
// most 256 principals, no NUL in the key id, and principals, option names,
// force-command and source-address that are UTF-8 without a NUL.
//
// Damaged encoding gives an error matching onecrypto.ErrFormat, and a
// signature that does not verify onecrypto.ErrTampered. SHA-1 ("ssh-rsa") and
// unknown algorithms give onecrypto.ErrUnsupported, too many principals
// onecrypto.ErrLimit, and a key the policy rejects onecrypto.ErrPolicy.
func (c *Certificate) VerifySignature() error {
	if c.SignatureKey != nil && c.SignatureAlgorithm == KeyTypeRSA && c.SignatureKey.Type == KeyTypeRSA {
		return unsupported("certificate signature with SHA-1")
	}
	_, err := c.VerifySignatureUnder(SignatureAlgorithms(), nil, time.Time{})
	if errors.Is(err, errs.ErrTampered) {
		return errSignature
	}
	return err
}

// VerifySignatureUnder is [Certificate.VerifySignature] with the algorithms,
// the policy and the reference time of the caller, as in
// [PublicKey.VerifySignature], and it says what a security key reported. The
// certificate must have been parsed or issued here: changes to its exported
// fields are not what was signed.
func (c *Certificate) VerifySignatureUnder(algorithms []string, p *policy.Policy, at time.Time) (*SignatureResult, error) {
	if c.SignatureKey == nil || c.signed == nil {
		return nil, errSignature
	}
	if err := c.checkStrict(); err != nil {
		return nil, err
	}
	return c.SignatureKey.VerifySignature(c.signed, c.signature, algorithms, p, at)
}
