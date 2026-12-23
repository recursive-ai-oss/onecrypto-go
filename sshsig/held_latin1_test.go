package sshsig_test

import (
	"crypto/ed25519"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/sshkey"
	"recursiveai.org/go/onecrypto/sshsig"
)

// A certificate whose key id is not UTF-8 signs as ssh-keygen lets it.
func TestCertificateWithLatin1KeyID(t *testing.T) {
	_, ca, _ := ed25519.GenerateKey(nil)
	_, user, _ := ed25519.GenerateKey(nil)
	authority, _ := sshkey.NewPublicKey(ca.Public())
	key, _ := sshkey.NewPublicKey(user.Public())
	cert, err := sshkey.IssueCertificate(key, ca, &sshkey.CertificateTemplate{
		CertType: sshkey.UserCertificate, KeyID: "Ren\xe9", Principals: []string{"alice"}, NeverExpires: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(strings.NewReader("m"), user, "file", &sshsig.SignOptions{Certificate: cert})
	if err != nil {
		t.Fatal(err)
	}
	signers, err := sshsig.ParseAllowedSigners(append([]byte("alice cert-authority "), authority.MarshalAuthorizedKey()...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sshsig.Verify(sig, strings.NewReader("m"), "file", "alice", signers, nil); err != nil {
		t.Error(err)
	}
}
