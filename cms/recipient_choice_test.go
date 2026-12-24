package cms_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
)

// rsaRecipient makes a key and a certificate whose subject key identifier is
// that of RFC 5280 4.2.1.2 (1).
func rsaRecipient(t testing.TB, serial int64) (*rsa.PrivateKey, *x509.Certificate) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	id := sha1.Sum(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "r"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), SubjectKeyId: id[:]}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, c
}

func TestRecipientChoiceWithoutCertificate(t *testing.T) {
	keyA, certA := rsaRecipient(t, 1)
	keyB, certB := rsaRecipient(t, 2)
	stranger, _ := rsaRecipient(t, 3)
	content := bytes.Repeat([]byte("content "), 9)
	tryEvery := &cms.DecryptOptions{AllowUnauthenticated: true, TryEveryPKCS1v15Recipient: true}

	for _, cipher := range []string{"gcm", "cbc"} {
		to := []cms.Recipient{{Certificate: certA, PKCS1v15: true}, {Certificate: certB, PKCS1v15: true}}
		var encrypt *cms.EncryptOptions
		if cipher == "cbc" {
			encrypt = &cms.EncryptOptions{Cipher: "AES-256-CBC"}
		}
		msg, err := cms.EncryptBytes(content, to, encrypt)
		if err != nil {
			t.Fatal(err)
		}
		open := func(k cms.RecipientKey, o *cms.DecryptOptions) error {
			got, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{k}, o)
			if err == nil && !bytes.Equal(got, content) {
				// Only unauthenticated content under a stand-in can do this.
				return onecrypto.ErrTampered
			}
			return err
		}
		for _, key := range []*rsa.PrivateKey{keyA, keyB} {
			if err := open(cms.RecipientKey{Key: key}, cbc); !errors.Is(err, onecrypto.ErrWrongKey) {
				t.Error(cipher, "no choice made:", err)
			}
			if err := open(cms.RecipientKey{Key: key}, tryEvery); err != nil {
				t.Error(cipher, "try every:", err)
			}
			opened := 0
			for i := range 2 {
				if open(cms.RecipientKey{Key: key, RecipientIndex: &i}, cbc) == nil {
					opened++
				}
			}
			if opened != 1 {
				t.Error(cipher, "positions that open:", opened)
			}
		}
		for i := range 2 {
			err := open(cms.RecipientKey{Key: keyA, Certificate: certA, RecipientIndex: &i}, cbc)
			if err != nil && !errors.Is(err, onecrypto.ErrWrongKey) {
				t.Error(cipher, "position with certificate:", err)
			}
		}
		if cipher == "gcm" {
			err := open(cms.RecipientKey{Key: stranger}, tryEvery)
			if !errors.Is(err, onecrypto.ErrWrongKey) || !errors.Is(err, onecrypto.ErrTampered) {
				t.Error("stranger:", err)
			}
		}
		for at, want := range map[int]error{2: onecrypto.ErrWrongKey, -1: onecrypto.ErrFormat} {
			if err := open(cms.RecipientKey{Key: keyA, RecipientIndex: &at}, cbc); !errors.Is(err, want) {
				t.Error(cipher, at, err)
			}
		}
	}
}

// A recipient named by the identifier of the key is the key's, certificate or
// not.
func TestRecipientNamedByKeyWithoutCertificate(t *testing.T) {
	_, certA := rsaRecipient(t, 1)
	keyB, certB := rsaRecipient(t, 2)
	for _, v15 := range []bool{true, false} {
		msg, err := cms.EncryptBytes([]byte("content"), []cms.Recipient{
			{Certificate: certA, PKCS1v15: v15, SubjectKeyID: true},
			{Certificate: certB, PKCS1v15: v15, SubjectKeyID: true},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{{Key: keyB}}, nil)
		if err != nil || string(got) != "content" {
			t.Error(v15, err)
		}
	}
}

// Two recipients that name one key open with its certificate and without.
func TestRecipientNamedTwice(t *testing.T) {
	key, certificate := rsaRecipient(t, 1)
	_, other := rsaRecipient(t, 2)
	for _, v15 := range []bool{true, false} {
		to := cms.Recipient{Certificate: certificate, PKCS1v15: v15, SubjectKeyID: true}
		msg, err := cms.EncryptBytes([]byte("content"), []cms.Recipient{to, to, {Certificate: other}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []cms.RecipientKey{{Key: key}, {Key: key, Certificate: certificate}} {
			if got, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{k}, nil); err != nil || string(got) != "content" {
				t.Error(v15, k.Certificate != nil, err)
			}
		}
		negative := -1
		_, _, err = cms.DecryptBytes(msg, []cms.RecipientKey{{Key: key}, {Key: key, RecipientIndex: &negative}}, nil)
		if !errors.Is(err, onecrypto.ErrFormat) {
			t.Error("negative position on a later key:", err)
		}
	}
}

func ExampleRecipientKey_recipientIndex() {
	// A message to several RSA keys, read with one of them and no
	// certificate: the caller says which recipient is theirs.
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	var to []cms.Recipient
	for i, k := range []*rsa.PrivateKey{key, other} {
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), NotAfter: time.Now().Add(time.Hour)}
		der, _ := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
		c, _ := x509.ParseCertificate(der)
		to = append(to, cms.Recipient{Certificate: c})
	}
	msg, _ := cms.EncryptBytes([]byte("hello"), to, nil)

	for at := range len(to) {
		plain, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{{Key: key, RecipientIndex: &at}}, nil)
		if err == nil {
			fmt.Printf("%s\n", plain)
		}
	}
	// Output: hello
}
