package pkcs12_test

import (
	"bytes"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkcs12"
	"recursiveai.org/go/onecrypto/pkix"
)

// Decode returns what Marshal took.
func TestDecode(t *testing.T) {
	ca, err := pkix.NewCA("CA")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.IssueTLSServer("a.test")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := leaf.Certificate.X509()
	if err != nil {
		t.Fatal(err)
	}
	root, err := ca.Certificate.X509()
	if err != nil {
		t.Fatal(err)
	}
	data, err := pkcs12.Marshal(leaf.PrivateKey, cert, nil, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	file, err := pkcs12.Parse(data, []byte("pw"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The issuer goes first in the file: the certificate of the key is found by
	// its key, not by its place.
	file.Certificates = append([]*pkcs12.Certificate{{Raw: root.Raw}}, file.Certificates...)
	if data, err = file.Marshal([]byte("pw"), nil); err != nil {
		t.Fatal(err)
	}
	key, got, chain, err := pkcs12.Decode(data, []byte("pw"), nil)
	if err != nil || key == nil || got == nil || !bytes.Equal(got.Raw, cert.Raw) || len(chain) != 1 ||
		!bytes.Equal(chain[0].Raw, root.Raw) {
		t.Fatal(got, chain, err)
	}
	if key, _, _, err := pkcs12.Decode(data, []byte("wrong"), nil); key != nil || !errors.Is(err, onecrypto.ErrPassphrase) {
		t.Fatal(err)
	}
	file.Keys = append(file.Keys, file.Keys[0])
	if data, err = file.Marshal([]byte("pw"), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := pkcs12.Decode(data, []byte("pw"), nil); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Fatal(err)
	}
}
