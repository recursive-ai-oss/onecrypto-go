package openpgp

import (
	"bytes"
	"testing"

	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// newCertificate makes a version 6 certificate, or a version 4 one for the
// legacy type.
func newCertificate(t testing.TB, typ KeyType) *Certificate {
	t.Helper()
	version := 6
	if typ == Curve25519Legacy {
		version = 4
	}
	c, err := Generate(&GenerateOptions{Version: version, Type: typ, UserIDs: []string{"a <a@example.org>"}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// RFC 9580 5.2.3.36: a signature in an encrypted message names its recipient.
func TestIntendedRecipientNamed(t *testing.T) {
	alice, bob := newCertificate(t, Curve25519), newCertificate(t, Curve25519)
	msg, err := EncryptBytes([]byte("hello"), Keyring{bob}, &EncryptOptions{Signers: []Signer{{Certificate: alice}}})
	if err != nil {
		t.Fatal(err)
	}
	_, r, err := DecryptBytes(msg, Keyring{bob}, &DecryptOptions{Verify: &VerifyOptions{Signers: Keyring{alice}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range r.Signatures[0].Packet.Hashed {
		if p.Type == packet.SubIntendedRecipient && bytes.Equal(p.Data[1:], bob.Fingerprint()) {
			return
		}
	}
	t.Error("no recipient named")
}
