package cms

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"io"

	"recursiveai.org/go/onecrypto/policy"
)

// Recipient is one recipient of a new message. Set exactly one of
// Certificate, KEK and Password.
type Recipient struct {
	// Certificate of an RSA key (RSAES-OAEP key transport) or of an ECDH or
	// X25519 key (key agreement), or of an ML-KEM key (RFC 9629). PKCS #1
	// v1.5 key transport is never written.
	Certificate *x509.Certificate
	// KEK is a key-encryption key both sides hold, named by KeyID.
	KEK   []byte
	KeyID []byte
	// Password derives the key with PBKDF2.
	Password []byte
	// OAEPHash is the hash of RSAES-OAEP. Zero means SHA-256.
	OAEPHash crypto.Hash
	// SubjectKeyID identifies the certificate by subject key identifier.
	SubjectKeyID bool
}

// EncryptOptions controls encryption. A nil *EncryptOptions is the zero
// value.
type EncryptOptions struct {
	// Cipher encrypts the content. Empty means AES-256-GCM, which makes an
	// AuthEnvelopedData; a CBC cipher makes an EnvelopedData, which does not
	// detect alteration.
	Cipher policy.Algorithm
	// ContentType is the type of the content. Empty means id-data.
	ContentType asn1.ObjectIdentifier
	// AuthAttributes are authenticated but not encrypted (AuthEnvelopedData
	// only).
	AuthAttributes []Attribute
	// UnprotectedAttributes are neither.
	UnprotectedAttributes []Attribute
	// Policy judges algorithms and keys. Nil means policy.Standard.
	Policy *policy.Policy
	// Rand replaces crypto/rand in tests. It must not be set otherwise.
	Rand io.Reader
}

// Encrypt encrypts content to every recipient and writes an AuthEnvelopedData
// or EnvelopedData to w, with indefinite lengths (BER). CBC content is not held
// in memory; GCM content is, up to MaxContentSize, because the standard
// library's GCM works on whole messages.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported
// without writing.
func Encrypt(w io.Writer, content io.Reader, to []Recipient, opts *EncryptOptions) error {
	return notImplemented("encryption")
}

// EncryptBytes encrypts content and returns a DER message.
//
// Not implemented yet: see [Encrypt].
func EncryptBytes(content []byte, to []Recipient, opts *EncryptOptions) ([]byte, error) {
	var out bytes.Buffer
	if err := Encrypt(&out, bytes.NewReader(content), to, opts); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
