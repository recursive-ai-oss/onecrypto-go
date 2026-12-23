package sshkey_test

import (
	"crypto/ed25519"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto/sshkey"
)

// A key id is free text: ssh-keygen -I takes any bytes but NUL.
func TestKeyIDInLatin1(t *testing.T) {
	_, authority, _ := ed25519.GenerateKey(nil)
	key, _ := sshkey.NewPublicKey(authority.Public())
	const id = "Ren\xe9"
	c, err := sshkey.IssueCertificate(key, authority, &sshkey.CertificateTemplate{
		CertType: sshkey.UserCertificate, KeyID: id, Principals: []string{"alice"}, NeverExpires: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.VerifySignature(); err != nil || c.KeyID != id {
		t.Fatal(err)
	}
	list := &sshkey.RevocationList{}
	if err := list.RevokeKeyID(nil, id); err != nil {
		t.Fatal(err)
	}
	file, err := list.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := sshkey.ParseRevocationList(file, sshkey.RevocationLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if err := back.CheckCertificate(c); !errors.Is(err, sshkey.ErrRevoked) {
		t.Fatal(err)
	}
}
