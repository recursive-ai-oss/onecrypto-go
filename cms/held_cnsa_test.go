package cms_test

import (
	"crypto/x509"
	"testing"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/policy"
)

func TestCNSA2MLKEM1024(t *testing.T) {
	key, err := mlkem.GenerateKey(mlkem.MLKEM1024())
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := pqCertificate(t, key.Public(), x509.KeyUsageKeyEncipherment)
	msg, err := cms.EncryptBytes([]byte("a letter"), []cms.Recipient{{PKIXCertificate: leaf}}, &cms.EncryptOptions{Policy: policy.CNSA2()})
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{{PKIXCertificate: leaf, Key: key}}, &cms.DecryptOptions{AllowUnauthenticated: true, Policy: policy.CNSA2()})
	if err != nil || string(plain) != "a letter" {
		t.Error(err)
	}
}
