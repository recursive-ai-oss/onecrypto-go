package xmldsig_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto/xmldsig"
)

// A sound signature over a part of a document is refused when the whole was
// meant.
func TestMustCoverRoot(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opts := &xmldsig.VerifyOptions{Keys: []crypto.PublicKey{key.Public()}, MustCoverRoot: true}
	whole := sign(t, `<doc><v Id="v">1</v><w>2</w></doc>`, xmldsig.Signer{Key: key}, nil)
	if _, err := xmldsig.Verify([]byte(whole), opts); err != nil {
		t.Fatal(err)
	}
	part := sign(t, `<doc><v Id="v">1</v><w>2</w></doc>`, xmldsig.Signer{Key: key},
		&xmldsig.SignOptions{References: []xmldsig.SignReference{{URI: "#v"}}})
	if _, err := xmldsig.Verify([]byte(part), opts); !errors.Is(err, xmldsig.ErrNotCovered) {
		t.Fatal("part only:", err)
	}
}
