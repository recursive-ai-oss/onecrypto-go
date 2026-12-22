package openpgp_test

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/policy"
)

func ExampleCertificate_RemovePassphrases() {
	c := ada()
	if err := c.ChangePassphrase([]byte("correct horse"), nil); err != nil {
		log.Fatal(err)
	}
	locked, err := c.RemovePassphrases([]byte("correct horse"))
	fmt.Println(locked, err)
	// Output: 0 <nil>
}

func ExampleSplitCleartext() {
	var msg bytes.Buffer
	err := openpgp.SignCleartext(&msg, strings.NewReader("hello\n"), []openpgp.Signer{{Certificate: ada()}}, nil)
	if err != nil {
		log.Fatal(err)
	}
	text, signatures, err := openpgp.SplitCleartext(&msg, policy.Limits{})
	fmt.Printf("%q %d %v\n", text, len(signatures), err)
	// Output: "hello" 1 <nil>
}

func ExampleCertificate_VerifyCertification() {
	c := ada()
	u := c.UserIDs[0]
	fmt.Println(c.VerifyCertification(u, u.Signatures[0], c, nil))
	// Output: <nil>
}

func ExampleCertificate_UserIDState() {
	c := ada()
	state := c.UserIDState(c.UserIDs[0], time.Time{}, nil)
	fmt.Println(state.Signature != nil, state.Expired, state.Revoked)
	// Output: true false false
}

func TestRemovePassphrases(t *testing.T) {
	c := ada()
	if err := c.ChangePassphrase([]byte("first"), nil); err != nil {
		t.Fatal(err)
	}
	keys := len(c.Keys())
	if n, err := c.RemovePassphrases([]byte("wrong")); err != nil || n != keys {
		t.Fatalf("wrong passphrase: %d locked, %v", n, err)
	}
	if _, err := openpgp.SignBytes(nil, []openpgp.Signer{{Certificate: c}}, nil); !errors.Is(err, onecrypto.ErrPassphrase) {
		t.Fatalf("signing with a locked key: %v", err)
	}
	if n, err := c.RemovePassphrases([]byte("wrong"), []byte("first")); err != nil || n != 0 {
		t.Fatalf("%d locked, %v", n, err)
	}
	if _, err := openpgp.SignBytes(nil, []openpgp.Signer{{Certificate: c}}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyCertification(t *testing.T) {
	c, other := ada(), ada()
	u := c.UserIDs[0]
	s := u.Signatures[0]
	if err := c.VerifyCertification(u, s, other, nil); err == nil {
		t.Error("accepted under another issuer")
	}
	if err := c.VerifyCertification(other.UserIDs[0], s, other, nil); err == nil {
		t.Error("accepted for another certificate")
	}
	if err := c.VerifyCertification(nil, s, c, nil); err == nil {
		t.Error("a certification accepted as a direct key signature")
	}
}

func TestUserIDStateRevoked(t *testing.T) {
	c := ada()
	if err := c.RevokeUserID(c.UserIDs[0].ID, openpgp.RevocationReason{Code: 32}, nil); err != nil {
		t.Fatal(err)
	}
	if s := c.UserIDState(c.UserIDs[0], time.Time{}, nil); s.Signature != nil || !s.Revoked {
		t.Fatalf("%+v", s)
	}
}

func FuzzSplitCleartext(f *testing.F) {
	f.Add(load("a6-cleartext.asc"))
	f.Add(load("gpg-ed25519.clear.asc"))
	f.Add([]byte("-----BEGIN PGP SIGNED MESSAGE-----\n\n- -x\n-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		limits := policy.Limits{}
		text, signatures, err := openpgp.SplitCleartext(bytes.NewReader(data), limits)
		if err != nil {
			return
		}
		if len(text) > len(data)*2 {
			t.Fatalf("%d bytes of text from %d", len(text), len(data))
		}
		for _, s := range signatures {
			if s == nil {
				t.Fatal("a nil signature")
			}
		}
	})
}
