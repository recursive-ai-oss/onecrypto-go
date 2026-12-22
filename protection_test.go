package onecrypto_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"slices"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkcs12"
	"recursiveai.org/go/onecrypto/policy"
)

func TestLoadPairsByPublicKey(t *testing.T) {
	certificate := func() (*ecdsa.PrivateKey, *x509.Certificate) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
		raw, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return k, c
	}
	key, own := certificate()
	_, other := certificate()
	for _, chain := range [][]*x509.Certificate{{own}, nil} {
		data, err := pkcs12.Marshal(key, other, chain, []byte("pw"))
		if err != nil {
			t.Fatal(err)
		}
		l, err := onecrypto.Load(data, &onecrypto.LoadOptions{Passphrase: []byte("pw")})
		if err != nil {
			t.Fatal(err)
		}
		switch c := l.PrivateKeys[0].Certificate; {
		case chain == nil && c != nil:
			t.Error("another key's certificate paired")
		case chain != nil && (c == nil || !bytes.Equal(c.Raw, own.Raw)):
			t.Error("the identifier won over the public key")
		}
	}
}

func TestLoadFlagsProtection(t *testing.T) {
	for name, want := range map[string][]policy.Algorithm{
		"pkcs12/testdata/openssl-legacy.p12": {"3DES-CBC", "PBKDF2", "RC2-CBC", "SHA-1"},
		"pkcs8/testdata/p256.3des.der":       {"3DES-CBC", "PBKDF2", "SHA-1"},
		"sshkey/testdata/enc-aes128-cbc":     {policy.AES128CBC},
		"sshkey/testdata/enc-aes256-ctr":     nil,
	} {
		l, err := onecrypto.Load(fixture(t, name), &onecrypto.LoadOptions{Passphrase: []byte("secret")})
		if err != nil {
			t.Fatal(name, err)
		}
		var got []policy.Algorithm
		for _, d := range l.Warnings {
			got = append(got, d.Algorithm)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: flagged %v, want %v", name, got, want)
		}
	}
}
