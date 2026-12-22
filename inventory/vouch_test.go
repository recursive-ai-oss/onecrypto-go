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

func TestReSignPGPStrangerBeside(t *testing.T) {
	dir := t.TempDir()
	friendKey, friend := newPGPKey(t, "friend")
	strangerKey, _ := newPGPKey(t, "stranger")
	mineKey, _ := newPGPKey(t, "mine")
	content := []byte("content\n")
	var signatures []byte
	for _, secret := range [][]byte{friendKey, strangerKey} {
		ring, err := openpgp.ParseCertificates(secret, Request{}.Limits)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := openpgp.SignDetached(&b, bytes.NewReader(content), []openpgp.Signer{{Certificate: ring[0]}},
			&openpgp.SignOptions{Time: fixTime}); err != nil {
			t.Fatal(err)
		}
		signatures = append(signatures, b.Bytes()...)
	}
	public, err := friend.Armored()
	if err != nil {
		t.Fatal(err)
	}
	q := Request{Verb: ReSign, Path: put(t, dir, "both.sig", signatures), Content: put(t, dir, "content", content),
		SignerKey: put(t, dir, "mine.asc", mineKey), VerifyCertificates: []string{put(t, dir, "friend.asc", public)}}
	refused(t, dir, q, InvalidOriginal)
	q.Force = "checked by hand"
	r := fix(t, q)
	report := strings.Join(r.Report, "\n")
	if !strings.Contains(report, `original signer: "friend"`) || !strings.Contains(report, "claimed to be key") {
		t.Fatal("the signers are not named:", report)
	}
}

// A key that takes the place of one nobody saw is not written in the clear
// without the caller's word.
func TestReplacementKeyNeedsWord(t *testing.T) {
	dir, _, leaf, q := withCA(t)
	q.AllowUnencryptedKey = false
	q.Password = []byte("pw")
	q.CAKey = put(t, dir, "locked.key", keyPEM(t, readKey(t, q.CAKey), "pw"))
	refused(t, dir, q, MissingInput)
	put(t, dir, "leaf.key", keyPEM(t, leaf.key, "pw"))
	self := issue(t, "self", nil, false)
	refused(t, dir, Request{Verb: Reissue, Target: "ml-dsa-44", Path: put(t, dir, "self.pem", self.cert.PEM())}, MissingInput)
	signed, err := cms.SignBytes([]byte("content"), []cms.Signer{signer(t, leaf)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	refused(t, dir, Request{Verb: ReSign, Target: "ml-dsa-65", Path: put(t, dir, "s.p7m", signed),
		VerifyCertificates: []string{q.CACertificate}}, MissingInput)
	q.NewPassphrase = []byte("new")
	r := fix(t, q)
	if data := readFile(t, r.Files[len(r.Files)-1]); !bytes.Contains(data, []byte("ENCRYPTED PRIVATE KEY")) {
		t.Fatal("not protected")
	}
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
