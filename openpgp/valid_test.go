package openpgp_test

import (
	"bytes"
	"fmt"
	"log"
	"testing"

	"recursiveai.org/go/onecrypto/openpgp"
)

func newSigner(name string) *openpgp.Certificate {
	c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{name}})
	if err != nil {
		log.Fatal(err)
	}
	return c
}

func ExampleResult_Valid() {
	stranger, ada := newSigner("stranger"), newSigner("Ada")
	var signature bytes.Buffer
	signers := []openpgp.Signer{{Certificate: stranger}, {Certificate: ada}}
	if err := openpgp.SignDetached(&signature, bytes.NewReader([]byte("release")), signers, nil); err != nil {
		log.Fatal(err)
	}
	result, err := openpgp.VerifyDetached(&signature, bytes.NewReader([]byte("release")),
		&openpgp.VerifyOptions{Signers: openpgp.Keyring{ada}})
	if err != nil {
		log.Fatal(err)
	}
	// The first signature is by a key that is not trusted.
	valid := result.Valid()
	fmt.Println(len(result.Signatures), len(valid), valid[0].Signer.UserIDs[0].ID)
	// Output: 2 1 Ada
}

// What [openpgp.ToBeSigned.SignerOpts] returns is what the signer needs, for a
// key that signs a digest and for one that signs a message.
func TestPreparedSignerOpts(t *testing.T) {
	for _, kind := range []openpgp.KeyType{openpgp.Curve25519, openpgp.RSA3072, openpgp.NISTP256} {
		c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"a"}, Type: kind})
		if err != nil {
			t.Fatal(err)
		}
		p, err := openpgp.PrepareDetached(bytes.NewReader(nil), []openpgp.Signer{{Certificate: c}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range p.ToBeSigned() {
			want := s.Hash
			if kind == openpgp.Curve25519 {
				want = 0
			}
			if got := s.SignerOpts().HashFunc(); got != want {
				t.Errorf("%v: SignerOpts %v, want %v", kind, got, want)
			}
		}
	}
}

// Armored is what to give to others; ArmoredSecret is the backup of the key.
func ExampleCertificate_ArmoredSecret() {
	ada := newSigner("Ada")
	public, err := ada.Armored()
	if err != nil {
		log.Fatal(err)
	}
	secret, err := ada.ArmoredSecret()
	if err != nil {
		log.Fatal(err)
	}
	for _, block := range [][]byte{public, secret} {
		first, _, _ := bytes.Cut(block, []byte("\n"))
		fmt.Printf("%s\n", bytes.TrimSpace(first))
	}
	// Output:
	// -----BEGIN PGP PUBLIC KEY BLOCK-----
	// -----BEGIN PGP PRIVATE KEY BLOCK-----
}
