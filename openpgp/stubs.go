package openpgp

import (
	"crypto"
	"io"
	"time"

	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// ReadCertificates reads the certificates of r.
func ReadCertificates(r io.Reader, l policy.Limits) (Keyring, error) {
	return nil, notImplemented("reading keys")
}

// ParseCertificates reads the certificates of data.
func ParseCertificates(data []byte, l policy.Limits) (Keyring, error) {
	return nil, notImplemented("reading keys")
}

// WriteTo writes the certificate.
func (c *Certificate) WriteTo(w io.Writer) (int64, error) { return 0, notImplemented("writing keys") }

// Public returns the certificate without secret key data.
func (c *Certificate) Public() (*Certificate, error) { return nil, notImplemented("writing keys") }

// Key returns a key by fingerprint or key ID.
func (c *Certificate) Key(id []byte) *Key { return nil }

// State judges the key.
func (k *Key) State(at time.Time, p *policy.Policy) KeyState { return KeyState{} }

// SigningKey returns the key that would sign.
func (c *Certificate) SigningKey(at time.Time, p *policy.Policy) (*Key, error) {
	return nil, notImplemented("key state")
}

// EncryptionKeys returns the keys to encrypt to.
func (c *Certificate) EncryptionKeys(at time.Time, p *policy.Policy) []*Key { return nil }

// ByUserID returns the certificates with the user ID.
func (r Keyring) ByUserID(id string) Keyring { return nil }

// ByEmail returns the certificates with the mail address.
func (r Keyring) ByEmail(address string) Keyring { return nil }

// ByID returns the certificates with a key of the fingerprint or key ID.
func (r Keyring) ByID(id []byte) Keyring { return nil }

// Verify verifies an inline signed message.
func Verify(dst io.Writer, msg io.Reader, opts *VerifyOptions) (*Result, error) {
	return nil, notImplemented("verification")
}

// VerifyBytes verifies an inline signed message in memory.
func VerifyBytes(msg []byte, opts *VerifyOptions) ([]byte, *Result, error) {
	return nil, nil, notImplemented("verification")
}

// VerifyDetached verifies signatures of content.
func VerifyDetached(signature, content io.Reader, opts *VerifyOptions) (*Result, error) {
	return nil, notImplemented("verification")
}

// VerifyCleartext verifies a cleartext signed message.
func VerifyCleartext(dst io.Writer, msg io.Reader, opts *VerifyOptions) (*Result, error) {
	return nil, notImplemented("verification")
}

func publicKey(k *packet.PublicKey) (crypto.PublicKey, error) {
	return nil, notImplemented("keys")
}
