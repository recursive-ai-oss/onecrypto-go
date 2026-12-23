package inventory

import (
	"bytes"
	"crypto"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/policy"
)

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

func TestProtectedKeys(t *testing.T) {
	dir := t.TempDir()
	key := newECDSA(t)
	k := Request{Verb: Reissue, Path: put(t, dir, "k.pem", keyPEM(t, key, "old")), Target: "ml-dsa-44"}
	refused(t, dir, k, MissingInput)
	k.Password = []byte("nope")
	refused(t, dir, k, WrongKey)
	check := func(q Request, password string) {
		t.Helper()
		r := fix(t, q)
		last := r.Files[len(r.Files)-1]
		data := readFile(t, last)
		if password == "" {
			if !bytes.Contains(data, []byte("BEGIN PRIVATE KEY")) {
				t.Fatal("not in the clear")
			}
		} else if _, err := pkcs8.ParsePEM(data, []byte(password), policy.Limits{}); err != nil ||
			!bytes.Contains(data, []byte("ENCRYPTED")) {
			t.Fatal("not protected", err)
		}
		for _, f := range r.Files {
			if err := os.Remove(f); err != nil {
				t.Fatal(err)
			}
		}
	}
	k.Password = []byte("old")
	check(k, "old")
	k.NewPassphrase = []byte("new")
	check(k, "new")
	k.NewPassphrase, k.AllowUnencryptedKey = nil, true
	check(k, "")

	// A protected key behind another block in the same file still counts.
	self := issue(t, "self", nil, false)
	both := Request{Verb: Reissue, Target: "ml-dsa-44",
		Path: put(t, dir, "both.pem", append(self.cert.PEM(), keyPEM(t, self.key, "old")...))}
	refused(t, dir, both, MissingInput)
	both.Password = []byte("old")
	check(both, "old")
	params := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7}})
	after := Request{Verb: Reissue, Target: "ml-dsa-44", Password: []byte("old"),
		Path: put(t, dir, "after.pem", append(params, keyPEM(t, key, "old")...))}
	check(after, "old")
}

// A new subkey as unprotected as the key it joins is still reported.
func TestRotateReportsUnencryptedSubkey(t *testing.T) {
	dir := t.TempDir()
	secret, _ := newPGPKey(t, "open")
	r := fix(t, Request{Verb: Rotate, Path: put(t, dir, "key.asc", secret)})
	if report := strings.Join(r.Report, "\n"); !strings.Contains(report, "unencrypted") {
		t.Fatal(report)
	}
}

func readKey(t *testing.T, name string) crypto.PrivateKey {
	t.Helper()
	info, err := pkcs8.ParsePEM(readFile(t, name), nil, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	key, err := info.Key()
	if err != nil {
		t.Fatal(err)
	}
	return key
}
