package inventory

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sshkey"
)

var fixTime = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

type pair struct {
	cert *pkix.Certificate
	key  *ecdsa.PrivateKey
}

func newECDSA(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keyPEM(t *testing.T, key crypto.PrivateKey, password string) []byte {
	t.Helper()
	data, err := pkcs8.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	label := "PRIVATE KEY"
	if password != "" {
		if data, err = pkcs8.Encrypt(data, []byte(password), &pkcs8.EncryptOptions{Iterations: 1000}); err != nil {
			t.Fatal(err)
		}
		label = "ENCRYPTED PRIVATE KEY"
	}
	return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: data})
}

// issue makes a certificate; a nil parent makes it self-signed.
func issue(t *testing.T, cn string, parent *pair, ca bool, extra ...pkix.Extension) *pair {
	t.Helper()
	key := newECDSA(t)
	info, err := pkix.NewPublicKeyInfo(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	name, err := pkix.NewName(pkix.RDN{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: append([]byte{0x0c, byte(len(cn))}, cn...)}})
	if err != nil {
		t.Fatal(err)
	}
	var extensions pkix.Extensions
	if ca {
		bc, err := pkix.BasicConstraints{CA: true}.Extension()
		if err != nil {
			t.Fatal(err)
		}
		ku, err := pkix.KeyUsageExtension(x509.KeyUsageCertSign)
		if err != nil {
			t.Fatal(err)
		}
		extensions = append(extensions, bc, ku)
	}
	extensions = append(extensions, extra...)
	tmpl := &pkix.CertificateTemplate{Subject: name, PublicKey: info, NotBefore: fixTime.AddDate(-1, 0, 0),
		NotAfter: fixTime.AddDate(1, 0, 0), Extensions: extensions}
	var issuer *pkix.Certificate
	signer := key
	if parent != nil {
		issuer, signer = parent.cert, parent.key
	}
	c, err := pkix.CreateCertificate(tmpl, issuer, signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &pair{c, key}
}

func put(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range list {
		out = append(out, e.Name())
	}
	return out
}

func fix(t *testing.T, q Request) *Result {
	t.Helper()
	q.Apply, q.Time = true, fixTime
	r, err := Fix(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// refused checks that the fix fails as said and writes nothing.
func refused(t *testing.T, dir string, q Request, want Failure) {
	t.Helper()
	before := entries(t, dir)
	q.Apply, q.Time = true, fixTime
	r, err := Fix(context.Background(), q)
	var fe *FixError
	if !errors.As(err, &fe) || fe.Failure != want || r != nil {
		t.Fatalf("got %v, want %s", err, want)
	}
	if after := entries(t, dir); !slices.Equal(before, after) {
		t.Fatalf("a refused fix changed the directory: %v", after)
	}
}

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func readCertificate(t *testing.T, name string) *pkix.Certificate {
	t.Helper()
	c, err := pkix.ParseCertificate(derOf(readFile(t, name), "CERTIFICATE"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// withCA puts a CA and a certificate it issued in a new directory.
func withCA(t *testing.T) (dir string, ca, leaf *pair, q Request) {
	dir = t.TempDir()
	ca = issue(t, "CA", nil, true)
	leaf = issue(t, "leaf", ca, false)
	q = Request{Verb: Reissue, Path: put(t, dir, "web.pem", leaf.cert.PEM()), Target: "ml-dsa-44", AllowUnencryptedKey: true,
		CACertificate: put(t, dir, "ca.pem", ca.cert.PEM()), CAKey: put(t, dir, "ca.key", keyPEM(t, ca.key, ""))}
	return dir, ca, leaf, q
}

func TestReissue(t *testing.T) {
	dir, ca, leaf, q := withCA(t)

	dry := q
	dry.Time = fixTime
	before := entries(t, dir)
	r, err := Fix(context.Background(), dry)
	if err != nil || len(r.Files) != 2 || !slices.Equal(before, entries(t, dir)) {
		t.Fatalf("dry run: %v", err)
	}

	r = fix(t, q)
	c := readCertificate(t, r.Files[0])
	if _, err := c.VerifySignature(ca.cert.PublicKey, &pkix.VerifyOptions{Time: fixTime}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.Subject.Raw, leaf.cert.Subject.Raw) {
		t.Fatal("the subject changed")
	}
	// Nothing is overwritten, the second time or through a link.
	refused(t, dir, q, UnsupportedInput)
	linked := q
	linked.Out = filepath.Join(dir, "planted.pem")
	if err := os.Symlink(filepath.Join(dir, "victim"), linked.Out); err == nil {
		refused(t, dir, linked, UnsupportedInput)
	}

	// A key alone, and a certificate without a CA, which becomes a request.
	k := Request{Verb: Reissue, Path: put(t, dir, "k.pem", keyPEM(t, newECDSA(t), "")), Target: "ml-dsa-44"}
	if r = fix(t, k); len(r.Files) != 1 {
		t.Fatal(r.Files)
	}
	n := Request{Verb: Reissue, Path: put(t, dir, "other.pem", leaf.cert.PEM()), Target: "ml-dsa-44", AllowUnencryptedKey: true}
	r = fix(t, n)
	csr := readFile(t, r.Files[0])
	if !bytes.Contains(csr, []byte("CERTIFICATE REQUEST")) {
		t.Fatal("no request")
	}
	// And the request again.
	fix(t, Request{Verb: Reissue, Path: r.Files[0], Out: filepath.Join(dir, "again.csr"), Target: "ml-dsa-44",
		AllowUnencryptedKey: true})
	// A self-signed certificate is made again as one.
	self := issue(t, "self", nil, false)
	r = fix(t, Request{Verb: Reissue, Path: put(t, dir, "self.pem", self.cert.PEM()), Target: "ml-dsa-44",
		AllowUnencryptedKey: true})
	if !readCertificate(t, r.Files[0]).SelfSigned() {
		t.Fatal("not self-signed")
	}
}

func TestReissueRefusals(t *testing.T) {
	dir, ca, leaf, q := withCA(t)
	bad := q
	bad.Target = "ml-dsa-99"
	refused(t, dir, bad, UnsupportedTarget)
	bad.Target = "ml-kem-768"
	refused(t, dir, bad, UnsupportedTarget)
	bad = q
	bad.CAKey = put(t, dir, "wrong.key", keyPEM(t, newECDSA(t), ""))
	refused(t, dir, bad, WrongKey)
	bad.CAKey = ""
	refused(t, dir, bad, MissingInput)
	bad = q
	bad.CACertificate, bad.CAKey = q.Path, put(t, dir, "leaf.key", keyPEM(t, leaf.key, ""))
	refused(t, dir, bad, UnsupportedInput) // not a CA
	bad = q
	bad.Path = put(t, dir, "damaged.pem", ca.cert.PEM()[:200])
	refused(t, dir, bad, UnsupportedInput)
}

func TestCAExtensions(t *testing.T) {
	dir, ca, _, q := withCA(t)
	private := pkix.Extension{ID: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 7}, Value: []byte{5, 0}}
	q.Path = put(t, dir, "extra.pem", issue(t, "extra", ca, false, private).cert.PEM())
	r := fix(t, q)
	if _, ok := readCertificate(t, r.Files[0]).Extensions.Find(private.ID); ok {
		t.Fatal("an unknown extension was signed")
	}
	if !strings.Contains(strings.Join(r.Report, "\n"), "1.3.6.1.4.1.99999.7") {
		t.Fatal("not reported", r.Report)
	}
	private.Critical = true
	q.Path = put(t, dir, "critical.pem", issue(t, "critical", ca, false, private).cert.PEM())
	refused(t, dir, q, UnsupportedInput)
	q.Force = "no"
	refused(t, dir, q, UnsupportedInput)
}

// What someone else issued gets no power from the caller's CA.
func TestForeignCertificates(t *testing.T) {
	dir, _, _, q := withCA(t)
	other := issue(t, "other CA", nil, true)
	ocsp, err := pkix.ExtendedKeyUsageExtension([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 9}})
	if err != nil {
		t.Fatal(err)
	}
	issuers := put(t, dir, "old-ca.pem", other.cert.PEM())
	for name, foreign := range map[string]*pair{
		"sub": issue(t, "sub", other, true), "responder": issue(t, "responder", other, false, ocsp),
		"stranger": issue(t, "stranger", nil, true),
	} {
		f := q
		f.Path = put(t, dir, name+".pem", foreign.cert.PEM())
		refused(t, dir, f, InvalidOriginal)
		if name != "stranger" {
			f.VerifyCertificates = []string{issuers}
		} else {
			f.Force = "cross-certification agreed"
		}
		fix(t, f)
	}
	// An end-entity the caller picks may move to a new CA, and the report
	// says where it did not come from.
	f := q
	f.Path = put(t, dir, "moved.pem", issue(t, "moved", other, false).cert.PEM())
	if r := fix(t, f); !strings.Contains(strings.Join(r.Report, "\n"), "neither this CA") {
		t.Fatal(r.Report)
	}
	// One that a list turned up may not.
	f.Path = put(t, dir, "listed.pem", issue(t, "listed", other, false).cert.PEM())
	before := entries(t, dir)
	out := FixAll(context.Background(), []Finding{{Verb: Reissue, Location: filepath.ToSlash(f.Path)},
		{Verb: Reissue, Location: filepath.ToSlash(q.CACertificate)}}, Request{CACertificate: q.CACertificate,
		CAKey: q.CAKey, Apply: true, Time: fixTime})
	var fe *FixError
	if len(out) != 1 || !errors.As(out[0].Err, &fe) || fe.Failure != InvalidOriginal || !slices.Equal(before, entries(t, dir)) {
		t.Fatal(out)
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

func TestWriteAllOrNothing(t *testing.T) {
	dir := t.TempDir()
	f := &fixer{q: Request{Path: filepath.Join(dir, "a.pem"), Apply: true}}
	f.add("*", []byte("first"), false)
	f.add("/no/such/directory", []byte("second"), true)
	r, err := f.write()
	if err == nil || r != nil || len(entries(t, dir)) != 0 {
		t.Fatal(err, entries(t, dir))
	}
}

func TestCappedBuffer(t *testing.T) {
	c := &capped{}
	c.b.Grow(maxInput)
	c.b.Write(make([]byte, maxInput))
	if _, err := c.Write([]byte{0}); err == nil {
		t.Fatal("grew past the bound")
	}
}

func signer(t *testing.T, p *pair) cms.Signer {
	t.Helper()
	c, err := x509.ParseCertificate(p.cert.Raw)
	if err != nil {
		t.Fatal(err)
	}
	return cms.Signer{Certificate: c, Key: p.key}
}

func TestReSign(t *testing.T) {
	dir, ca, leaf, q := withCA(t)
	content := []byte("content\n")
	signed, err := cms.SignBytes(content, []cms.Signer{signer(t, leaf)}, &cms.SignOptions{SigningTime: fixTime})
	if err != nil {
		t.Fatal(err)
	}
	next := issue(t, "next", ca, false)
	s := Request{Verb: ReSign, Path: put(t, dir, "s.p7m", signed), VerifyCertificates: []string{q.CACertificate},
		SignerCertificate: put(t, dir, "next.pem", next.cert.PEM()), SignerKey: put(t, dir, "next.key", keyPEM(t, next.key, ""))}
	for _, replace := range []bool{false, true} {
		s.Replace = replace
		s.Out = filepath.Join(dir, map[bool]string{false: "kept.p7m", true: "replaced.p7m"}[replace])
		r := fix(t, s)
		out := readFile(t, r.Files[0])
		got, _, err := cms.VerifyBytes(out, &cms.VerifyOptions{SignatureOnly: true, Time: fixTime})
		if err != nil || !bytes.Equal(got, content) {
			t.Fatal(err)
		}
		sd, err := cms.ParseSignedData(out, s.Limits)
		if err != nil || len(sd.Signers) != map[bool]int{false: 2, true: 1}[replace] {
			t.Fatal(err)
		}
	}
	s.Out = ""
	wrong := s
	wrong.SignerKey = q.CAKey
	refused(t, dir, wrong, WrongKey)
	flipped := bytes.Clone(signed)
	flipped[len(flipped)-5] ^= 1
	invalid := s
	invalid.Path = put(t, dir, "bad.p7m", flipped)
	refused(t, dir, invalid, InvalidOriginal)

	// A new signer from the caller's CA only for a signer it knows.
	stranger, err := cms.SignBytes(content, []cms.Signer{signer(t, issue(t, "stranger", nil, false))}, nil)
	if err != nil {
		t.Fatal(err)
	}
	made := Request{Verb: ReSign, Path: put(t, dir, "stranger.p7m", stranger), Target: "ed25519",
		CACertificate: q.CACertificate, CAKey: q.CAKey, AllowUnencryptedKey: true}
	refused(t, dir, made, InvalidOriginal)
	made.Path, made.Out = s.Path, filepath.Join(dir, "made.p7m")
	if r := fix(t, made); len(r.Files) != 3 {
		t.Fatal(r.Files)
	}
}

func TestReEncryptRefusals(t *testing.T) {
	dir, _, _, _ := withCA(t)
	old := issue(t, "old", nil, false)
	cert, err := x509.ParseCertificate(old.cert.Raw)
	if err != nil {
		t.Fatal(err)
	}
	message, err := cms.EncryptBytes([]byte("secret"), []cms.Recipient{{Certificate: cert}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	q := Request{Verb: ReEncrypt, Path: put(t, dir, "m.p7m", message), Key: put(t, dir, "old.key", keyPEM(t, old.key, "")),
		KeyCertificate: put(t, dir, "old.pem", old.cert.PEM())}
	refused(t, dir, q, MissingInput)
	q.Recipients = []string{q.KeyCertificate}
	refused(t, dir, q, UnsupportedTarget) // no post-quantum recipient
}

func newPGPKey(t *testing.T, name string) (secret []byte, c *openpgp.Certificate) {
	t.Helper()
	c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{name}, Time: fixTime.AddDate(0, -1, 0)})
	if err != nil {
		t.Fatal(err)
	}
	secret, err = c.ArmoredSecret()
	if err != nil {
		t.Fatal(err)
	}
	return secret, c
}

func newPQPGPKey(t *testing.T, name string) (secret []byte, c *openpgp.Certificate) {
	t.Helper()
	c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{name}, Type: openpgp.MLDSA65Ed25519,
		Time: fixTime.AddDate(0, -1, 0)})
	if err != nil {
		t.Fatal(err)
	}
	if secret, err = c.ArmoredSecret(); err != nil {
		t.Fatal(err)
	}
	return secret, c
}

func TestOpenPGP(t *testing.T) {
	dir := t.TempDir()
	oldSecret, old := newPGPKey(t, "old")
	newSecret, next := newPQPGPKey(t, "new")
	oldKey, newKey := put(t, dir, "old.asc", oldSecret), put(t, dir, "new.asc", newSecret)
	content := []byte("signed note\n")
	var sig bytes.Buffer
	if err := openpgp.SignDetached(&sig, bytes.NewReader(content), []openpgp.Signer{{Certificate: old}},
		&openpgp.SignOptions{Time: fixTime}); err != nil {
		t.Fatal(err)
	}
	s := Request{Verb: ReSign, Path: put(t, dir, "n.sig", sig.Bytes()), Content: put(t, dir, "n.txt", content),
		SignerKey: newKey}
	refused(t, dir, s, MissingInput) // nothing to check the old signature against
	s.VerifyCertificates = []string{newKey}
	refused(t, dir, s, InvalidOriginal)
	s.VerifyCertificates = []string{oldKey}
	r := fix(t, s)
	for _, ring := range []openpgp.Keyring{{old}, {next}} {
		if _, err := openpgp.VerifyDetached(bytes.NewReader(readFile(t, r.Files[0])), bytes.NewReader(content),
			&openpgp.VerifyOptions{Signers: ring, Time: fixTime}); err != nil {
			t.Fatal(err)
		}
	}

	var message bytes.Buffer
	if err := openpgp.Encrypt(&message, strings.NewReader("secret"), openpgp.Keyring{old}, nil); err != nil {
		t.Fatal(err)
	}
	e := Request{Verb: ReEncrypt, Path: put(t, dir, "m.pgp", message.Bytes()), Key: oldKey, Recipients: []string{newKey}}
	wrong := e
	wrong.Key = newKey
	refused(t, dir, wrong, WrongKey)
	flipped := bytes.Clone(message.Bytes())
	flipped[len(flipped)-3] ^= 1
	tampered := e
	tampered.Path = put(t, dir, "bad.pgp", flipped)
	// One error stands for both, so that nothing tells them apart.
	refused(t, dir, tampered, WrongKey)
	r = fix(t, e)
	var plain bytes.Buffer
	if _, err := openpgp.Decrypt(&plain, bytes.NewReader(readFile(t, r.Files[0])), openpgp.Keyring{next}, nil); err != nil ||
		plain.String() != "secret" {
		t.Fatal(err)
	}
}

func TestRotate(t *testing.T) {
	dir := t.TempDir()
	old := newECDSA(t)
	data, err := sshkey.MarshalPrivateKey(old, "user@example\nssh-ed25519 planted", []byte("old"), &sshkey.MarshalOptions{Rounds: 1})
	if err != nil {
		t.Fatal(err)
	}
	q := Request{Verb: Rotate, Path: put(t, dir, "id", data)}
	refused(t, dir, q, MissingInput)
	q.Password = []byte("old")
	r := fix(t, q)
	if _, err := sshkey.ParsePrivateKey(readFile(t, r.Files[0]), []byte("old"), policy.Limits{}); err != nil {
		t.Fatal(err)
	}
	if _, err := sshkey.ParsePrivateKey(readFile(t, r.Files[0]), nil, policy.Limits{}); err == nil {
		t.Fatal("not protected")
	}
	if line := readFile(t, r.Files[1]); bytes.Count(line, []byte("\n")) != 1 {
		t.Fatalf("the comment made a second line: %q", line)
	}
	q.Target = "ml-dsa-44"
	refused(t, dir, q, UnsupportedTarget)
}

func TestReSignTimestamp(t *testing.T) {
	dir, _, leaf, _ := withCA(t)
	signed, err := cms.SignBytes([]byte("content\n"), []cms.Signer{signer(t, leaf)}, &cms.SignOptions{SigningTime: fixTime})
	if err != nil {
		t.Fatal(err)
	}
	token := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	calls := 0
	s := Request{Verb: ReSign, Path: put(t, dir, "s.p7m", signed), Time: fixTime,
		SignerCertificate: put(t, dir, "s.pem", leaf.cert.PEM()), SignerKey: put(t, dir, "s.key", keyPEM(t, leaf.key, "")),
		VerifyCertificates: []string{put(t, dir, "v.pem", leaf.cert.PEM())},
		Replace:            true, Timestamp: func(_ context.Context, h crypto.Hash, digest []byte) ([]byte, error) {
			if calls++; h != crypto.SHA256 || len(digest) != 32 {
				t.Errorf("asked over %v, %d octets", h, len(digest))
			}
			return token, nil
		}}
	if _, err := Fix(context.Background(), s); err != nil || calls != 0 {
		t.Fatalf("a dry run: %v, %d calls", err, calls)
	}
	s.Apply = true
	result, err := Fix(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := cms.ParseSignedData(readFile(t, result.Files[0]), s.Limits)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := sd.Signers[0].UnsignedAttribute(oidTimeStampToken); !ok || !bytes.Equal(v[0], token) {
		t.Errorf("token %x, %v", v, ok)
	}

	s.Out = filepath.Join(dir, "other.p7m")
	s.Timestamp = func(context.Context, crypto.Hash, []byte) ([]byte, error) { return nil, errors.New("unreachable") }
	var refused *FixError
	if _, err := Fix(context.Background(), s); !errors.As(err, &refused) {
		t.Errorf("%v", err)
	}
	if _, err := os.Stat(s.Out); err == nil {
		t.Error("a refused fix wrote a file")
	}
}

func TestRotateOpenPGPSubkey(t *testing.T) {
	dir := t.TempDir()
	old, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"old"}, Time: fixTime.AddDate(0, -1, 0), Passphrase: []byte("old")})
	if err != nil {
		t.Fatal(err)
	}
	secret, err := old.ArmoredSecret()
	if err != nil {
		t.Fatal(err)
	}
	q := Request{Verb: Rotate, Path: put(t, dir, "key.asc", secret), Time: fixTime, Apply: true}
	refused(t, dir, q, MissingInput)
	q.Password = []byte("wrong")
	refused(t, dir, q, WrongKey)
	q.Password, q.Target = []byte("old"), "ml-kem-768"
	refused(t, dir, q, UnsupportedTarget)
	q.Target, q.NewPassphrase = "", []byte("new")
	r := fix(t, q)
	if len(r.Files) != 2 {
		t.Fatal(r.Files)
	}
	ring, err := openpgp.ParseCertificates(readFile(t, r.Files[0]), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	// Every secret key, old and new, is under the new passphrase.
	if _, err := ring[0].RemovePassphrases([]byte("new")); err != nil {
		t.Fatal(err)
	}
	for _, k := range ring[0].Keys() {
		if k.Secret.Protection.Usage != 0 {
			t.Error("still locked")
		}
	}
	published, err := openpgp.ParseCertificates(readFile(t, r.Files[1]), policy.Limits{})
	if err != nil || published[0].HasSecret() {
		t.Fatal("public file", err)
	}
	if keys := published[0].EncryptionKeys(fixTime, nil); !slices.ContainsFunc(keys, func(k *openpgp.Key) bool { return k.Algorithm() == packet.MLKEM768X25519 }) {
		t.Fatal("no new subkey")
	}
	// A second run leaves it alone.
	q.Path, q.Password, q.NewPassphrase = r.Files[0], []byte("new"), nil
	if again := fix(t, q); len(again.Files) != 0 {
		t.Fatal(again.Files)
	}
}

func TestRotateOpenPGPPrimary(t *testing.T) {
	dir := t.TempDir()
	secret, old := newPGPKey(t, "old")
	q := Request{Verb: Rotate, Path: put(t, dir, "key.asc", secret), Target: "ml-dsa-65", Time: fixTime, Apply: true}
	r := fix(t, q)
	if len(r.Files) != 3 {
		t.Fatal(r.Files)
	}
	ring, err := openpgp.ParseCertificates(readFile(t, r.Files[0]), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	next := ring[0]
	if next.Primary.Algorithm() != packet.MLDSA65Ed25519 || len(next.UserIDs) != 1 || next.UserIDs[0].ID != "old" {
		t.Fatal("new key")
	}
	certified := false
	for _, s := range next.UserIDs[0].Signatures {
		certified = certified || next.VerifyCertification(next.UserIDs[0], s, old, nil) == nil
	}
	if !certified {
		t.Error("not certified by the old key")
	}
	if state := old.Primary.State(fixTime, nil); !state.Valid {
		t.Fatal(state.Reason)
	}
	if err := old.AddRevocation(readFile(t, r.Files[2])); err != nil {
		t.Fatal(err)
	}
	if state := old.Primary.State(fixTime, nil); !state.Revoked {
		t.Error("the revocation does not revoke")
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
