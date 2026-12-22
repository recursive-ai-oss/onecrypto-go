package cms_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
)

// A sender may have computed the subject key identifier from the key in any of
// the ways of RFC 5280 4.2.1.2 and RFC 7093 2, while the recipient's
// certificate carries another one or none.
func TestComputedKeyIdentifiers(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certificate := func(id []byte) *x509.Certificate {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "r"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), SubjectKeyId: id}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	bits, spki := x509.MarshalPKCS1PublicKey(&key.PublicKey), certificate(nil).RawSubjectPublicKeyInfo
	one := sha1.Sum(bits)
	short := append([]byte{0x40 | one[12]&0x0f}, one[13:]...)
	two, three, five := sha256.Sum256(bits), sha512.Sum384(bits), sha512.Sum512(bits)
	whole := sha256.Sum256(spki)
	own := certificate([]byte("own identifier"))
	other := one
	other[0] ^= 1
	for _, c := range []struct {
		name string
		id   []byte
		ours bool
	}{
		{"own", own.SubjectKeyId, true},
		{"SHA-1", one[:], true},
		{"60 bits of SHA-1", short, true},
		{"SHA-256", two[:20], true},
		{"SHA-384", three[:20], true},
		{"SHA-512", five[:20], true},
		{"SHA-256 of the key info", whole[:], true},
		{"another key's", other[:], false},
		{"truncated", one[:19], false},
	} {
		msg, err := cms.EncryptBytes([]byte("content"), []cms.Recipient{{Certificate: certificate(c.id), SubjectKeyID: true}}, nil)
		if err != nil {
			t.Fatal(c.name, err)
		}
		mine := own
		_, _, err = cms.DecryptBytes(msg, []cms.RecipientKey{{Certificate: mine, Key: key}}, nil)
		if c.ours && err != nil || !c.ours && !errors.Is(err, onecrypto.ErrWrongKey) {
			t.Error(c.name, err)
		}
	}
}
