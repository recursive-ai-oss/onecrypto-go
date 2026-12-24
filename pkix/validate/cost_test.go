package validate

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"

	"recursiveai.org/go/onecrypto/pkix"
)

func TestCheckCost(t *testing.T) {
	n := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 16384), big.NewInt(1))
	der := x509.MarshalPKCS1PublicKey(&rsa.PublicKey{N: n, E: 1<<31 - 1})
	for _, oid := range []asn1.ObjectIdentifier{{1, 2, 840, 113549, 1, 1, 1}, {1, 2, 840, 113549, 1, 1, 10}} {
		key := pkix.PublicKeyInfo{Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid}, PublicKey: der}
		if got := checkCost(key, make([]byte, 2048)); got != 57 {
			t.Error(oid, got)
		}
		// Refused without the arithmetic.
		if got := checkCost(key, make([]byte, 256)); got != 1 {
			t.Error(oid, "wrong length:", got)
		}
	}
}

// checkCost relies on a signature of another length than the modulus being
// refused outright, even one of the same value.
func TestRSASignatureLength(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// PSS signatures are randomised, so one soon starts with a zero octet.
	var d [32]byte
	sig := []byte{1}
	for sig[0] != 0 {
		if sig, err = rsa.SignPSS(rand.Reader, key, crypto.SHA256, d[:], nil); err != nil {
			t.Fatal(err)
		}
	}
	if rsa.VerifyPSS(&key.PublicKey, crypto.SHA256, d[:], sig, nil) != nil ||
		rsa.VerifyPSS(&key.PublicKey, crypto.SHA256, d[:], sig[1:], nil) == nil ||
		rsa.VerifyPSS(&key.PublicKey, crypto.SHA256, d[:], append([]byte{0}, sig...), nil) == nil {
		t.Error("PSS: length not checked")
	}
	// PKCS #1 v1.5 is deterministic: digests are tried instead.
	sig = []byte{1}
	for i := 0; sig[0] != 0; i++ {
		d = sha256.Sum256([]byte{byte(i), byte(i >> 8)})
		if sig, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d[:]); err != nil {
			t.Fatal(err)
		}
	}
	if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, d[:], sig) != nil ||
		rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, d[:], sig[1:]) == nil ||
		rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, d[:], append([]byte{0}, sig...)) == nil {
		t.Error("PKCS #1 v1.5: length not checked")
	}
}
