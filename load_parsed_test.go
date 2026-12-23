package onecrypto_test

import (
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkix"
)

// Every kind of public structure comes back parsed, with its octets.
func TestLoadParsed(t *testing.T) {
	ca, err := pkix.NewCA("CA")
	if err != nil {
		t.Fatal(err)
	}
	list, err := ca.Revoke(pkix.ReasonUnspecified)
	if err != nil {
		t.Fatal(err)
	}
	request, _, err := pkix.NewRequest("a.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{list.Raw, request.Raw} {
		loaded, err := onecrypto.Load(raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case len(loaded.CRLs) == 1 && loaded.CRLs[0].Issuer.String() == "CN=CA":
		case len(loaded.CertificateRequests) == 1 && loaded.CertificateRequests[0].Subject.String() == "CN=a.test":
		default:
			t.Fatal(loaded.CRLs, loaded.CertificateRequests)
		}
	}
}

func TestLoadOpenPGPArmor(t *testing.T) {
	for _, data := range []string{
		"-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: 1\n\nAAAA\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n",
		"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\ntext\n",
	} {
		_, err := onecrypto.Load([]byte(data), nil)
		if !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Fatal(err)
		}
	}
}
