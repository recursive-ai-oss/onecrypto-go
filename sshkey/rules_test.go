package sshkey_test

import (
	"crypto/ed25519"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/sshkey"
)

// ssh-keygen -s refuses patterns and address bits beyond the prefix.
func TestSourceAddressEntries(t *testing.T) {
	for _, e := range []string{"192.0.2.*", "*", "192.0.2.?", "192.0.2.1/24", "2001:db8::1/32", "192.0.2.0/33"} {
		if _, err := sshkey.SourceAddressOption(e); !errors.Is(err, errs.ErrFormat) {
			t.Errorf("%q: %v", e, err)
		}
	}
	if _, err := sshkey.SourceAddressOption("192.0.2.1", "192.0.2.0/24", "2001:db8::/32", "::1"); err != nil {
		t.Error(err)
	}
}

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

// Serial numbers that join into one range are one record.
func TestRevocationListRecordsCountedAsWritten(t *testing.T) {
	alternate := func(l *sshkey.RevocationList, n int) {
		for range n {
			l.RevokeSerials(nil, 9, 9)
			l.RevokeSerials(nil, 1, 1)
		}
	}
	// Over the default limit before joining.
	l := &sshkey.RevocationList{}
	alternate(l, 2_100_000)
	file, err := l.Marshal()
	if err != nil {
		t.Fatal("a list of two serials:", err)
	}

	// A parsed list is held to the limits it was read with.
	l, err = sshkey.ParseRevocationList(file, sshkey.RevocationLimits{MaxRecords: 3})
	if err != nil {
		t.Fatal(err)
	}
	alternate(l, 100)
	if _, err := l.Marshal(); err != nil {
		t.Fatal(err)
	}
	l.RevokeSerials(nil, 20, 20)
	if _, err := l.Marshal(); !errors.Is(err, errs.ErrLimit) {
		t.Fatal("over the limit:", err)
	}
}
