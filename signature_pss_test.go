package onecrypto_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"recursiveai.org/go/onecrypto"
	ourpkix "recursiveai.org/go/onecrypto/pkix"
)

// pssInfo returns a public key held to RSASSA-PSS with one hash (RFC 4055).
func pssInfo(t *testing.T, k *rsa.PublicKey, oid asn1.ObjectIdentifier, salt int) ourpkix.PublicKeyInfo {
	t.Helper()
	type params struct {
		Hash pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
		MGF  pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
		Salt int                      `asn1:"explicit,tag:2"`
	}
	hash := pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.NullRawValue}
	h, err := asn1.Marshal(hash)
	if err != nil {
		t.Fatal(err)
	}
	p, err := asn1.Marshal(params{hash, pkix.AlgorithmIdentifier{
		Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}, Parameters: asn1.RawValue{FullBytes: h}}, salt})
	if err != nil {
		t.Fatal(err)
	}
	key := x509.MarshalPKCS1PublicKey(k)
	spki, err := asn1.Marshal(struct {
		A pkix.AlgorithmIdentifier
		K asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}, Parameters: asn1.RawValue{FullBytes: p}},
		asn1.BitString{Bytes: key, BitLength: len(key) * 8}})
	if err != nil {
		t.Fatal(err)
	}
	info, err := ourpkix.ParsePublicKeyInfo(spki)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestRestrictedPSSKey(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sha512 := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	info := pssInfo(t, &k.PublicKey, sha512, 64)
	message := []byte("message")
	for _, hash := range []crypto.Hash{crypto.SHA1, crypto.SHA256, crypto.SHA512} {
		d := hash.New()
		d.Write(message)
		signature, err := rsa.SignPSS(rand.Reader, k, hash, d.Sum(nil), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		if err != nil {
			t.Fatal(err)
		}
		s := onecrypto.SignatureScheme{Algorithm: onecrypto.RSAPSS, Hash: hash}
		allowed := hash == crypto.SHA512
		if err := s.Verify(info, message, signature); (err == nil) != allowed || s.Fits(info) != allowed {
			t.Error(hash, err)
		}
		if _, err := onecrypto.PrepareSignature(info, s, message, nil); (err == nil) != allowed {
			t.Error(hash, err)
		}
	}
	if s, err := onecrypto.DefaultScheme(info); err != nil || s.Hash != crypto.SHA512 {
		t.Error(s.Hash, err)
	}
	// No scheme has a salt longer than its hash.
	if _, err := onecrypto.DefaultScheme(pssInfo(t, &k.PublicKey, sha512, 100)); err == nil {
		t.Error("a scheme for a salt it cannot make")
	}
}
