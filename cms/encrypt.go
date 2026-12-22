package cms

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"io"
	"math/big"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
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

// RecipientKey is something a caller can decrypt with. Set Key, KEK or
// Password.
type RecipientKey struct {
	// Certificate of the key. It selects the matching recipient and is needed
	// to find it when several are listed.
	Certificate *x509.Certificate
	// Key is an RSA crypto.Decrypter, an *ecdh.PrivateKey or
	// *ecdsa.PrivateKey, an ML-KEM decapsulation key, or a
	// onecrypto.KeyAgreer for keys held elsewhere.
	Key crypto.PrivateKey
	// KEK is a key-encryption key, named by KeyID.
	KEK      []byte
	KeyID    []byte
	Password []byte
}

// DecryptOptions controls decryption. A nil *DecryptOptions is the zero value.
type DecryptOptions struct {
	// LegacyCiphers allows reading 3DES and RC2 content.
	LegacyCiphers bool
	// RequireAuthentication refuses CBC content, which cannot show that it was
	// not altered.
	RequireAuthentication bool
	// Time is the instant at which algorithms are judged. Zero means now.
	Time time.Time
	// Policy judges algorithms and keys and sets the limits. Nil means
	// policy.Standard.
	Policy *policy.Policy
}

// DecryptResult describes what was decrypted.
type DecryptResult struct {
	ContentType asn1.ObjectIdentifier
	Cipher      policy.Algorithm
	// Authenticated is true when an authentication tag covered the content.
	// When false (CBC), anyone who could modify the message could have changed
	// the plaintext.
	Authenticated bool
	// Key is the index of the RecipientKey that opened the message.
	Key                   int
	Warnings              []policy.Decision
	AuthAttributes        []Attribute
	UnprotectedAttributes []Attribute
}

// Decrypt reads an EnvelopedData or AuthEnvelopedData from msg and writes the
// plaintext to w.
//
// What has been written to w is UNVERIFIED until Decrypt returns a nil error:
// on any error, discard it. CBC content is streamed, and its padding, the only
// check it has, comes last; even success does not show it was not altered (see
// DecryptResult.Authenticated). GCM content is held in memory, up to
// MaxContentSize, and nothing is written before the tag has been checked.
//
// Once a recipient matched, a wrong key and altered data give one and the same
// error, which matches both onecrypto.ErrWrongKey and onecrypto.ErrTampered.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported
// without writing.
func Decrypt(w io.Writer, msg io.Reader, keys []RecipientKey, opts *DecryptOptions) (*DecryptResult, error) {
	return nil, notImplemented("decryption")
}

// DecryptBytes decrypts a whole message and returns the plaintext only when
// the error is nil. CBC plaintext is returned unauthenticated; check
// DecryptResult.Authenticated.
//
// Not implemented yet: see [Decrypt].
func DecryptBytes(msg []byte, keys []RecipientKey, opts *DecryptOptions) ([]byte, *DecryptResult, error) {
	var out bytes.Buffer
	res, err := Decrypt(&out, bytes.NewReader(msg), keys, opts)
	if err != nil {
		return nil, nil, err
	}
	return out.Bytes(), res, nil
}

// RecipientType is the kind of a RecipientInfo (RFC 5652 6.2).
type RecipientType uint8

// The kinds of recipient.
const (
	RecipientOther RecipientType = iota
	RecipientKeyTransport
	RecipientKeyAgreement
	RecipientKEK
	RecipientPassword
	RecipientKEM
)

// RecipientID names one recipient: by issuer and serial number, by subject key
// identifier, or by the identifier of a key-encryption key.
type RecipientID struct {
	Issuer       *pkix.Name
	SerialNumber *big.Int
	SubjectKeyID []byte
	KeyID        []byte
}

// RecipientInfo is one entry of the recipient list of a parsed message.
type RecipientInfo struct {
	Type    RecipientType
	Version int
	// IDs and EncryptedKeys run in parallel. Only a key agreement entry can
	// have more than one.
	IDs                    []RecipientID
	EncryptedKeys          [][]byte
	KeyEncryptionAlgorithm pkix.AlgorithmIdentifier
	// Raw is the whole RecipientInfo.
	Raw []byte
}

// EnvelopedData is a parsed EnvelopedData (RFC 5652 6.1).
type EnvelopedData struct {
	Version                    int
	OriginatorCertificates     []*pkix.Certificate
	CRLs                       [][]byte
	Recipients                 []*RecipientInfo
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	// EncryptedContent is nil when the content is detached.
	EncryptedContent      []byte
	UnprotectedAttributes []Attribute
}

// AuthEnvelopedData is a parsed AuthEnvelopedData (RFC 5083 2.1).
type AuthEnvelopedData struct {
	Version                    int
	OriginatorCertificates     []*pkix.Certificate
	CRLs                       [][]byte
	Recipients                 []*RecipientInfo
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           []byte
	AuthAttributes             []Attribute
	MAC                        []byte
	UnauthAttributes           []Attribute
}

// ParseEnvelopedData reads a whole ContentInfo holding EnvelopedData.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported.
func ParseEnvelopedData(data []byte, limits policy.Limits) (*EnvelopedData, error) {
	return nil, notImplemented("reading EnvelopedData")
}

// ParseAuthEnvelopedData reads a whole ContentInfo holding AuthEnvelopedData.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported.
func ParseAuthEnvelopedData(data []byte, limits policy.Limits) (*AuthEnvelopedData, error) {
	return nil, errs.New(errs.ErrUnsupported, "cms: reading AuthEnvelopedData is not implemented yet")
}
