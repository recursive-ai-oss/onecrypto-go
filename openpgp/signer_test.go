package openpgp_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/policy"
)

// A key built by hand, with the certificate's public key and another secret,
// passes for the certificate's until its signature is verified.
func TestInconsistentExternalSigner(t *testing.T) {
	for _, typ := range []openpgp.KeyType{openpgp.Curve25519, openpgp.Curve25519Legacy, openpgp.NISTP256} {
		made, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"a"}, Type: typ})
		if err != nil {
			t.Fatal(err)
		}
		var secret bytes.Buffer
		if _, err := made.WriteSecretTo(&secret); err != nil {
			t.Fatal(err)
		}
		ring, err := openpgp.ParseCertificates(secret.Bytes(), policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		pub := ring[0]
		var bad crypto.Signer
		if typ == openpgp.NISTP256 {
			other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			x, y := elliptic.Unmarshal(elliptic.P256(), pub.Primary.Public.MPIs[0].Bytes)
			bad = &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, D: other.D}
		} else {
			_, other, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			var point []byte
			if typ == openpgp.Curve25519Legacy {
				point = pub.Primary.Public.MPIs[0].Bytes[1:] // after the 0x40
			} else {
				point = pub.Primary.Public.Raw
			}
			bad = ed25519.PrivateKey(append(other.Seed(), point...))
		}
		var sig bytes.Buffer
		err = openpgp.SignDetached(&sig, strings.NewReader("the message"), []openpgp.Signer{{Certificate: pub, Key: bad}}, nil)
		if !errors.Is(err, onecrypto.ErrTampered) || sig.Len() != 0 {
			t.Errorf("type %d, SignDetached: %v, %d octets written", typ, err, sig.Len())
		}
		// The same key as the primary key of a new certificate.
		c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"b"}, PrimaryKey: bad})
		if !errors.Is(err, onecrypto.ErrTampered) || c != nil {
			t.Errorf("type %d, Generate: %v", typ, err)
		}
	}
}
