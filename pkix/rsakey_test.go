package pkix_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkix"
)

// RFC 8017 A.1.1: an RSA public key is the DER of n and e and nothing else.
func TestRSAPublicKeyHasOneEncoding(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	bits := x509.MarshalPKCS1PublicKey(&k.PublicKey)
	extra, err := asn1.Marshal(struct {
		N    *big.Int
		E, X int
	}{k.N, k.E, 0})
	if err != nil {
		t.Fatal(err)
	}
	for name, other := range map[string][]byte{"an element more": extra, "an octet more": append(slices.Clip(bits), 0)} {
		info := pkix.PublicKeyInfo{Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, Parameters: []byte{5, 0}}, PublicKey: other}
		raw, err := asn1.Marshal(struct {
			Algorithm struct {
				ID         asn1.ObjectIdentifier
				Parameters asn1.RawValue
			}
			Key asn1.BitString
		}{struct {
			ID         asn1.ObjectIdentifier
			Parameters asn1.RawValue
		}{info.Algorithm.Algorithm, asn1.NullRawValue}, asn1.BitString{Bytes: other, BitLength: 8 * len(other)}})
		if err != nil {
			t.Fatal(err)
		}
		if info, err = pkix.ParsePublicKeyInfo(raw); err != nil {
			t.Fatal(err)
		}
		if _, err := info.Key(); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, err)
		}
		if info.Bits() != 0 {
			t.Error(name, "has a size")
		}
	}
}
