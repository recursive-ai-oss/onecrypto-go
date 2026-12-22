package onecrypto_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/internal/keyapi"
)

// The two declarations of the interface stay identical.
var (
	_ keyapi.KeyAgreer    = onecrypto.KeyAgreer(nil)
	_ onecrypto.KeyAgreer = keyapi.KeyAgreer(nil)
)

func TestAgreer(t *testing.T) {
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kemKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	shared, ciphertext := kemKey.EncapsulationKey().Encapsulate()
	ecPublic, err := ec.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.ECDH(ecPublic)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		key        crypto.PrivateKey
		sent, want []byte
	}{{ec, peer.PublicKey().Bytes(), want}, {kemKey, ciphertext, shared}} {
		a, err := keyapi.Agreer(c.key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := a.SharedSecret(c.sent)
		if err != nil || !bytes.Equal(got, c.want) {
			t.Errorf("%T: %v", c.key, err)
		}
		if _, err := a.SharedSecret(c.sent[1:]); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%T short input: %v", c.key, err)
		}
	}
	if _, err := keyapi.Agreer("not a key"); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Error(err)
	}
}
