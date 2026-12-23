package inventory

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/openpgp"
)

// A message a stranger signed is not signed again in the caller's name.
func TestReSignStranger(t *testing.T) {
	dir := t.TempDir()
	org := issue(t, "organisation", nil, false)
	evil := issue(t, "stranger", nil, false)
	content := []byte("I owe the stranger.\n")
	signed, err := cms.SignBytes(content, []cms.Signer{signer(t, evil)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	q := Request{Verb: ReSign, Path: put(t, dir, "invoice.p7m", signed), Replace: true,
		SignerCertificate: put(t, dir, "org.pem", org.cert.PEM()), SignerKey: put(t, dir, "org.key", keyPEM(t, org.key, ""))}
	refused(t, dir, q, InvalidOriginal)
	fresh := q
	fresh.SignerCertificate, fresh.SignerKey, fresh.Target, fresh.AllowUnencryptedKey = "", "", "ml-dsa-65", true
	refused(t, dir, fresh, InvalidOriginal)
	// Another of the same name, or one that the stranger issued, is no help.
	other := q
	other.VerifyCertificates = []string{put(t, dir, "other.pem", issue(t, "stranger", nil, false).cert.PEM())}
	refused(t, dir, other, InvalidOriginal)
	before := entries(t, dir)
	out := FixAll(context.Background(), []Finding{{Verb: ReSign, Location: filepath.ToSlash(q.Path)}},
		Request{SignerCertificate: q.SignerCertificate, SignerKey: q.SignerKey, Apply: true, Time: fixTime})
	var fe *FixError
	if len(out) != 1 || !errors.As(out[0].Err, &fe) || fe.Failure != InvalidOriginal || !slices.Equal(before, entries(t, dir)) {
		t.Fatal(out)
	}

	q.Force = "checked by hand"
	r := fix(t, q)
	if report := strings.Join(r.Report, "\n"); !strings.Contains(report, `original signer: "CN=stranger"`) {
		t.Fatal("the signer is not named:", report)
	}
}

// Vouching is for every signer: by name, or by the CA that issued them.
func TestReSignVouched(t *testing.T) {
	dir := t.TempDir()
	org := issue(t, "organisation", nil, false)
	ca := issue(t, "CA", nil, true)
	leaf := issue(t, "leaf", ca, false)
	evil := issue(t, "stranger", nil, false)
	content := []byte("content")
	sign := func(name string, pairs ...*pair) Request {
		var signers []cms.Signer
		for _, p := range pairs {
			signers = append(signers, signer(t, p))
		}
		signed, err := cms.SignBytes(content, signers, nil)
		if err != nil {
			t.Fatal(err)
		}
		return Request{Verb: ReSign, Path: put(t, dir, name, signed), SignerCertificate: put(t, dir, "org.pem", org.cert.PEM()),
			SignerKey: put(t, dir, "org.key", keyPEM(t, org.key, ""))}
	}
	cas := put(t, dir, "ca.pem", ca.cert.PEM())
	leaves := put(t, dir, "leaf.pem", leaf.cert.PEM())

	q := sign("byca.p7m", leaf)
	q.VerifyCertificates = []string{cas}
	fix(t, q)
	q = sign("bycacert.p7m", leaf)
	q.CACertificate = cas
	fix(t, q)
	q = sign("byname.p7m", leaf)
	q.VerifyCertificates = []string{leaves}
	fix(t, q)
	q = sign("two.p7m", leaf, evil)
	q.VerifyCertificates = []string{cas}
	refused(t, dir, q, InvalidOriginal)
	// A named certificate that is not a CA's vouches for nothing it issued.
	q = sign("under.p7m", issue(t, "under", leaf, false))
	q.VerifyCertificates = []string{leaves}
	refused(t, dir, q, InvalidOriginal)
}

func TestReEncryptPGPClassical(t *testing.T) {
	dir := t.TempDir()
	oldKey, old := newPGPKey(t, "old")
	_, next := newPGPKey(t, "next")
	var message bytes.Buffer
	if err := openpgp.Encrypt(&message, strings.NewReader("content"), openpgp.Keyring{old}, nil); err != nil {
		t.Fatal(err)
	}
	public, err := next.Armored()
	if err != nil {
		t.Fatal(err)
	}
	refused(t, dir, Request{Verb: ReEncrypt, Path: put(t, dir, "m.pgp", message.Bytes()), Key: put(t, dir, "old.asc", oldKey),
		Recipients: []string{put(t, dir, "next.asc", public)}}, UnsupportedTarget)
}
