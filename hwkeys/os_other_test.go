//go:build !(windows && (amd64 || arm64)) && !(darwin && arm64 && !ios)

package hwkeys_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/hwkeys"
)

func TestOSKeysElsewhere(t *testing.T) {
	if _, err := hwkeys.OpenCNGKey("name", nil); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Errorf("OpenCNGKey: %v", err)
	}
	if _, err := hwkeys.FindOSKey(nil, nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Errorf("no certificate: %v", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{Raw: []byte{0}, PublicKey: &key.PublicKey}
	if _, err := hwkeys.FindOSKey(cert, nil); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Errorf("FindOSKey: %v", err)
	}
}
