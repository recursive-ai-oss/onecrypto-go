package onecrypto_test

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"

	"recursiveai.org/go/onecrypto"
)

var schemeKey = ed25519.NewKeyFromSeed(make([]byte, 32))

func ExampleSignatureScheme() {
	scheme, err := onecrypto.DefaultScheme(schemeKey.Public())
	if err != nil {
		panic(err)
	}
	// schemeKey may as well be a key in a token, an agent or a service.
	signature, err := scheme.Sign(schemeKey, []byte("message"))
	if err != nil {
		panic(err)
	}
	fmt.Println(scheme.Algorithm, scheme.Verify(schemeKey.Public(), []byte("message"), signature))
	// Output: Ed25519 <nil>
}

func ExamplePreparedSignature() {
	// Here, where the public key and the message are.
	prepared, err := onecrypto.PrepareSignature(schemeKey.Public(),
		onecrypto.SignatureScheme{Algorithm: onecrypto.Ed25519}, []byte("message"), nil)
	if err != nil {
		panic(err)
	}
	state, err := prepared.MarshalBinary()
	if err != nil {
		panic(err)
	}

	// Where the private key is.
	elsewhere := ed25519.Sign(schemeKey, prepared.ToSign())

	// Here again, from the state alone.
	restored, err := onecrypto.ParsePreparedSignature(state, nil)
	if err != nil {
		panic(err)
	}
	signature, err := restored.Complete(elsewhere)
	fmt.Println(len(signature), err)
	// Output: 64 <nil>
}

func TestSchemeRefusals(t *testing.T) {
	sha1 := onecrypto.SignatureScheme{Algorithm: onecrypto.ECDSA, Hash: crypto.SHA1}
	unknown := onecrypto.SignatureScheme{Algorithm: onecrypto.ECDSA, Hash: crypto.Hash(99)}
	for _, s := range []onecrypto.SignatureScheme{sha1, unknown, {}} {
		if _, err := onecrypto.PrepareSignatureDigest(schemeKey.Public(), s, make([]byte, 20), nil); err == nil {
			t.Error(s, "was prepared")
		}
		if _, err := s.SignDigest(schemeKey, make([]byte, 20)); err == nil {
			t.Error(s, "signed")
		}
	}
	scheme := onecrypto.SignatureScheme{Algorithm: onecrypto.Ed25519}
	if err := scheme.Verify(schemeKey.Public(), []byte("m"), make([]byte, 64)); !errors.Is(err, onecrypto.ErrTampered) {
		t.Error(err)
	}
}

func FuzzParsePreparedSignature(f *testing.F) {
	p, err := onecrypto.PrepareSignature(schemeKey.Public(), onecrypto.SignatureScheme{Algorithm: onecrypto.Ed25519}, []byte("m"), nil)
	if err != nil {
		f.Fatal(err)
	}
	state, err := p.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(state)
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := onecrypto.ParsePreparedSignature(data, nil)
		if err != nil {
			return
		}
		if again, err := p.MarshalBinary(); err != nil || string(again) != string(data) {
			t.Fatal("accepted another encoding")
		}
	})
}
