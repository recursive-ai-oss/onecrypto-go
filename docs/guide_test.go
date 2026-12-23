// The code of guide.md lives here, so that it is built and run.
// TestGuideQuotesThisFile fails when the two differ.
package docs_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/age"
	"recursiveai.org/go/onecrypto/agent"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/minisign"
	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sigstore"
	"recursiveai.org/go/onecrypto/sshkey"
	"recursiveai.org/go/onecrypto/sshsig"
	"recursiveai.org/go/onecrypto/tsp"
	"recursiveai.org/go/onecrypto/xmldsig"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// authority is a CA made for the run, with what signing and verifying need.
type authority struct {
	ca   *pkix.Identity
	root *x509.Certificate
	crl  *pkix.CRL
}

func newAuthority() authority {
	ca := must(pkix.NewCA("Example Root"))
	return authority{ca, must(ca.Certificate.X509()), must(ca.Revoke(pkix.ReasonUnspecified))}
}

func (a authority) signer() *pkix.Identity { return must(a.ca.IssueSigner("alice@example.com")) }

func load(data, passphrase []byte) error {
	loaded, err := onecrypto.Load(data, &onecrypto.LoadOptions{Passphrase: passphrase})
	if err != nil {
		return err
	}
	for _, c := range loaded.Certificates {
		fmt.Println("certificate", c.Subject)
	}
	for _, k := range loaded.PrivateKeys {
		if signer, ok := k.Signer(); ok {
			fmt.Printf("signing key %T\n", signer.Public())
		}
	}
	for _, w := range loaded.Warnings {
		fmt.Println("weak protection:", w.Algorithm, w.Reason)
	}
	return nil
}

func signMail(entity string, alice *pkix.Identity) (signature []byte, micalg string, err error) {
	signer := cms.Signer{PKIXCertificate: alice.Certificate, Key: alice.PrivateKey}
	micalg, err = cms.MICAlg(signer)
	if err != nil {
		return nil, "", err
	}
	signature, err = cms.SignBytes([]byte(entity), []cms.Signer{signer}, &cms.SignOptions{Detached: true})
	return signature, micalg, err
}

func verifyMail(signature []byte, entity, from string, roots []*x509.Certificate, crls []*pkix.CRL) (string, error) {
	res, err := cms.VerifyDetached(bytes.NewReader(signature), strings.NewReader(entity),
		&cms.VerifyOptions{Roots: roots, CRLs: crls})
	status := "signed"
	switch {
	case errors.Is(err, validate.ErrRevocationUnknown):
		// Nothing is wrong, but whether the certificate was withdrawn is open.
		// Say so wherever the signature is shown.
		status = "signed (revocation not checked)"
	case err != nil:
		return "", err
	}
	// A trusted signature says who signed, not that they wrote this mail:
	// compare the certificate with the sender yourself.
	for _, s := range res.Signers {
		for _, address := range s.EmailAddresses() {
			if strings.EqualFold(address, from) {
				return status + " by the sender", nil
			}
		}
	}
	return status + " by someone else", nil
}

func encryptMail(entity []byte, to *pkix.Certificate) ([]byte, error) {
	// AES-256-GCM unless told otherwise. For a reader that knows only CBC,
	// set Cipher: policy.AES256CBC.
	return cms.EncryptBytes(entity, []cms.Recipient{{PKIXCertificate: to}}, nil)
}

func decryptMail(message []byte, bob *pkix.Identity) ([]byte, error) {
	keys := []cms.RecipientKey{{PKIXCertificate: bob.Certificate, Key: bob.PrivateKey}}
	content, res, err := cms.DecryptBytes(message, keys, nil)
	if err != nil {
		return nil, err
	}
	fmt.Println(res.Cipher, res.Authenticated)
	return content, nil
}

func makeKey(dir string, passphrase []byte) (public []byte, err error) {
	alice, err := openpgp.Generate(&openpgp.GenerateOptions{
		UserIDs:    []string{"Alice <alice@example.com>"},
		Passphrase: passphrase,
		Lifetime:   2 * 365 * 24 * time.Hour,
	})
	if err != nil {
		return nil, err
	}
	// The secret key: your own storage only.
	secret, err := alice.ArmoredSecret()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "alice.key"), secret, 0o600); err != nil {
		return nil, err
	}
	// The public key, to hand out. It never holds secret key data.
	return alice.Armored()
}

func encryptPGP(data, bobPublic []byte, secretFile string, passphrase []byte) ([]byte, error) {
	bob, err := openpgp.ParseCertificates(bobPublic, policy.Limits{})
	if err != nil {
		return nil, err
	}
	secret, err := os.ReadFile(secretFile)
	if err != nil {
		return nil, err
	}
	alice, err := openpgp.ParseCertificates(secret, policy.Limits{})
	if err != nil {
		return nil, err
	}
	unlock := func(*openpgp.Key) ([]byte, error) { return passphrase, nil }
	return openpgp.EncryptBytes(data, bob, &openpgp.EncryptOptions{
		Signers: []openpgp.Signer{{Certificate: alice[0]}},
		Sign:    openpgp.SignOptions{Passphrase: unlock},
		Armor:   true,
	})
}

func decryptPGP(message []byte, mine, senders openpgp.Keyring, passphrase []byte) ([]byte, error) {
	content, _, err := openpgp.DecryptBytes(message, mine, &openpgp.DecryptOptions{
		Passphrase: func(*openpgp.Key) ([]byte, error) { return passphrase, nil },
		// Demand a good signature from one of senders, inside the encryption.
		Verify: &openpgp.VerifyOptions{Signers: senders},
	})
	return content, err
}

func signPGP(file string, signers []openpgp.Signer, trusted openpgp.Keyring) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	var signature bytes.Buffer
	if err := openpgp.SignDetached(&signature, f, signers, nil); err != nil {
		return err
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	res, err := openpgp.VerifyDetached(&signature, f, &openpgp.VerifyOptions{Signers: trusted})
	if err != nil {
		return err
	}
	for _, s := range res.Valid() {
		fmt.Printf("good signature by %X\n", s.Signer.Fingerprint())
	}
	return nil
}

func checkServer(leaf *pkix.Certificate, roots, intermediates []*pkix.Certificate, crls []*pkix.CRL) error {
	report, err := validate.Validate(leaf, &validate.Options{
		Anchors:       validate.Anchors(roots...),
		Intermediates: intermediates,
		CRLs:          crls,
		ServerName:    "www.example.com",
	})
	// The error is nil only when the verdict is Valid. The report says more.
	switch {
	case err == nil && report.Revocation == validate.RevocationGood:
		fmt.Println("valid, not revoked")
	case err == nil:
		// Only when the options allow an unknown status.
		fmt.Println("valid, revocation not checked")
	case errors.Is(err, validate.ErrRevocationUnknown):
		fmt.Println("nothing wrong found, but revocation could not be checked")
	default:
		return err
	}
	return nil
}

func checkRevocation(ctx context.Context, leaf, issuer *pkix.Certificate,
	send func(context.Context, []byte) ([]byte, error)) error {
	nonce := ocsp.NewNonce()
	request, err := ocsp.CreateRequest(issuer, []*pkix.Certificate{leaf}, &ocsp.RequestOptions{Nonce: nonce})
	if err != nil {
		return err
	}
	response, err := send(ctx, request)
	if err != nil {
		return err
	}
	// A nil error means that an authorised responder says "good", now.
	status, err := ocsp.Verify(response, leaf, issuer, &ocsp.VerifyOptions{Nonce: nonce})
	if err != nil {
		return fmt.Errorf("status %v: %w", status.Status, err)
	}
	return nil
}

func stamp(ctx context.Context, data []byte, roots []*pkix.Certificate, crls []*pkix.CRL,
	send func(context.Context, []byte) ([]byte, error)) error {
	client := &tsp.Client{Send: send}
	digest := sha256.Sum256(data)
	token, err := client.Timestamp(ctx, crypto.SHA256, digest[:])
	if err != nil {
		return err
	}
	// The client checked that the token answers the request; trust is decided
	// here.
	report, err := tsp.VerifyToken(token, data, &tsp.VerifyOptions{
		Validate: validate.Options{Anchors: validate.Anchors(roots...), CRLs: crls},
	})
	if err != nil {
		return err
	}
	fmt.Println("existed at", report.Info.Time)
	return nil
}

func signXML(key *ecdsa.PrivateKey) error {
	signed, err := xmldsig.Sign([]byte("<order><total>100</total></order>"), xmldsig.Signer{Key: key}, nil)
	if err != nil {
		return err
	}
	res, err := xmldsig.Verify(signed, &xmldsig.VerifyOptions{
		Keys:          []crypto.PublicKey{key.Public()},
		MustCoverRoot: true,
	})
	if err != nil {
		return err
	}
	// Read from what was signed, never by parsing the file again.
	order := res.Signatures[0].References[0].Element
	total, _ := order.Child("", "total")
	fmt.Println(total.Text())
	return nil
}

func signXAdES(ctx context.Context, invoice []byte, id *pkix.Identity, roots []*x509.Certificate, crls []*pkix.CRL) error {
	certificate, err := id.Certificate.X509()
	if err != nil {
		return err
	}
	signed, err := ades.SignXAdES(ctx, invoice, xmldsig.Signer{Key: id.PrivateKey, Certificate: certificate}, nil)
	if err != nil {
		return err
	}
	res, err := ades.VerifyXAdES(signed, &ades.VerifyOptions{Roots: roots, CRLs: crls})
	if err != nil {
		return err
	}
	s := res.Signatures[0]
	total := res.Document.Root().Children()[0]
	fmt.Println(s.Indication, s.Level, s.Covers(total))
	return nil
}

func sealFile(dst io.Writer, src io.Reader, to age.Recipient) error {
	return age.Encrypt(dst, src, []age.Recipient{to}, nil)
}

func openFile(path string, src io.Reader, identity age.Identity) error {
	out, err := os.CreateTemp(filepath.Dir(path), "partial-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name()) // does nothing after the rename
	defer out.Close()
	if err := age.Decrypt(out, src, identity); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(out.Name(), path)
}

func signRelease(release []byte) error {
	key, err := minisign.GenerateKey()
	if err != nil {
		return err
	}
	sig, err := minisign.Sign(bytes.NewReader(release), key, &minisign.SignOptions{TrustedComment: "version 1"})
	if err != nil {
		return err
	}
	v, err := minisign.Verify(sig, bytes.NewReader(release), key.Public(), nil)
	if err != nil {
		return err
	}
	fmt.Println(v.TrustedComment)
	return nil
}

func signSSH(release []byte, signer crypto.Signer, allowedSigners []byte) error {
	signature, err := sshsig.Sign(bytes.NewReader(release), signer, "file", nil)
	if err != nil {
		return err
	}
	// The format of the file ssh-keygen -Y verify takes.
	allowed, err := sshsig.ParseAllowedSigners(allowedSigners)
	if err != nil {
		return err
	}
	_, err = sshsig.Verify(signature, bytes.NewReader(release), "file", "alice@example.com", allowed, nil)
	return err
}

func checkBundle(bundle, artifact, trustedRoot []byte, workflow string) error {
	root, err := sigstore.ParseTrustedRoot(trustedRoot, policy.Limits{})
	if err != nil {
		return err
	}
	report, err := sigstore.Verify(bundle, artifact, root, sigstore.Identity{
		Subject: workflow,
		Issuer:  "https://token.actions.githubusercontent.com",
	})
	if err != nil {
		return err
	}
	fmt.Println("signed at", report.Time)
	return nil
}

func signWithAgent(ctx context.Context, pub crypto.PublicKey, release io.Reader) ([]byte, error) {
	ssh := agent.NewSSH(agent.SSHOptions{Socket: agent.SSHSocketFromEnvironment()})
	key, err := ssh.Key(ctx, pub)
	if err != nil {
		return nil, err
	}
	return sshsig.Sign(release, key, "file", nil)
}

func signInTwoSteps(content []byte, certificate *x509.Certificate,
	elsewhere func(digest []byte, hash crypto.Hash) ([]byte, error)) ([]byte, error) {
	signers := []cms.Signer{{Certificate: certificate}} // no Key
	prepared, err := cms.Prepare(bytes.NewReader(content), signers, &cms.SignOptions{Detached: true})
	if err != nil {
		return nil, err
	}
	state, err := prepared.MarshalBinary() // store it until the signature arrives
	if err != nil {
		return nil, err
	}
	tbs := prepared.ToBeSigned()[0]
	signature, err := elsewhere(tbs.Digest, tbs.Hash)
	if err != nil {
		return nil, err
	}
	restored, err := cms.ParsePrepared(state, policy.Limits{})
	if err != nil {
		return nil, err
	}
	var message bytes.Buffer
	err = restored.Complete(&message, nil, [][]byte{signature})
	return message.Bytes(), err
}

func strictOptions(roots []*x509.Certificate) (*cms.VerifyOptions, error) {
	p := policy.Strict() // or policy.Standard(), policy.CNSA2()
	p.Limits.MaxContentSize = 32 << 20
	p.Limits.MaxSigners = 4
	return &cms.VerifyOptions{Roots: roots, Policy: p}, nil
}

func fipsPolicy() (*policy.Policy, error) {
	p := policy.Standard()
	p.FIPS = true
	// Fails when the program does not run in FIPS 140-3 mode.
	return p, p.CheckFIPS()
}

func describe(err error) string {
	var refused *policy.Error
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, validate.ErrRevocationUnknown): // before ErrPolicy
		return "revocation not checked"
	case errors.As(err, &refused):
		return "refused by policy: " + refused.Error()
	case errors.Is(err, onecrypto.ErrDecryption): // before ErrWrongKey, ErrTampered
		return "cannot decrypt: wrong key or altered data"
	case errors.Is(err, onecrypto.ErrPassphrase):
		return "passphrase missing or wrong"
	case errors.Is(err, onecrypto.ErrTampered):
		return "integrity or signature check failed"
	case errors.Is(err, onecrypto.ErrWrongKey):
		return "no key or certificate fits"
	case errors.Is(err, onecrypto.ErrPolicy):
		return "not trusted or not allowed"
	case errors.Is(err, onecrypto.ErrUnsupported):
		return "not supported"
	case errors.Is(err, onecrypto.ErrLimit):
		return "over a resource limit"
	case errors.Is(err, onecrypto.ErrFormat):
		return "malformed"
	}
	return "I/O or other error: " + err.Error()
}

func TestLoad(t *testing.T) {
	a := newAuthority()
	ring := must(openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"A <a@example.com>"}}))
	if err := load(a.ca.Certificate.PEM(), nil); err != nil {
		t.Fatal(err)
	}
	if err := load(must(ring.Armored()), nil); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Fatal(err)
	}
}

func TestMail(t *testing.T) {
	a := newAuthority()
	alice := a.signer()
	const entity = "Content-Type: text/plain\r\n\r\nHello.\r\n"
	signature, micalg, err := signMail(entity, alice)
	if err != nil || micalg != "sha-256" {
		t.Fatal(micalg, err)
	}
	roots, crls := []*x509.Certificate{a.root}, []*pkix.CRL{a.crl}
	for _, c := range []struct {
		from string
		crls []*pkix.CRL
		want string
	}{
		{"ALICE@example.com", crls, "signed by the sender"},
		{"mallory@example.com", crls, "signed by someone else"},
		{"alice@example.com", nil, "signed (revocation not checked) by the sender"},
	} {
		if got, err := verifyMail(signature, entity, c.from, roots, c.crls); got != c.want || err != nil {
			t.Error(got, err)
		}
	}
	if _, err := verifyMail(signature, entity+"x", "alice@example.com", roots, crls); !errors.Is(err, onecrypto.ErrTampered) {
		t.Error(err)
	}
	if _, err := verifyMail(signature, entity, "alice@example.com", []*x509.Certificate{newAuthority().root}, crls); err == nil {
		t.Error("another root was accepted")
	}

	bob := must(a.ca.IssueEncryption("bob@example.com"))
	message, err := encryptMail([]byte(entity), bob.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decryptMail(message, bob); err != nil || string(got) != entity {
		t.Fatal(err)
	}
	cbc := must(cms.EncryptBytes([]byte(entity), []cms.Recipient{{PKIXCertificate: bob.Certificate}},
		&cms.EncryptOptions{Cipher: policy.AES256CBC}))
	if _, err := decryptMail(cbc, bob); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error(err)
	}
}

func TestOpenPGP(t *testing.T) {
	dir, passphrase := t.TempDir(), []byte("correct horse")
	public, err := makeKey(dir, passphrase)
	if err != nil || !bytes.Contains(public, []byte("PUBLIC KEY BLOCK")) {
		t.Fatal(err)
	}
	bob := must(openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"Bob <bob@example.com>"}}))
	message, err := encryptPGP([]byte("hello"), must(bob.Armored()), filepath.Join(dir, "alice.key"), passphrase)
	if err != nil {
		t.Fatal(err)
	}
	alice := must(openpgp.ParseCertificates(public, policy.Limits{}))
	got, err := decryptPGP(message, openpgp.Keyring{bob}, alice, nil)
	if err != nil || string(got) != "hello" {
		t.Fatal(err)
	}
	if got, err := decryptPGP(message, openpgp.Keyring{bob}, openpgp.Keyring{bob}, nil); err == nil || got != nil {
		t.Error("an unknown sender was accepted")
	}

	file := filepath.Join(dir, "release")
	if err := os.WriteFile(file, []byte("1.0"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := signPGP(file, []openpgp.Signer{{Certificate: bob}}, openpgp.Keyring{bob}); err != nil {
		t.Fatal(err)
	}
}

func TestCertificates(t *testing.T) {
	ctx := context.Background()
	a := newAuthority()
	server := must(a.ca.IssueTLSServer("www.example.com"))
	roots := []*pkix.Certificate{a.ca.Certificate}
	for _, crls := range [][]*pkix.CRL{{a.crl}, nil} {
		if err := checkServer(server.Certificate, roots, nil, crls); err != nil {
			t.Fatal(err)
		}
	}

	responder := &ocsp.Responder{Issuer: a.ca.Certificate, Key: a.ca.PrivateKey,
		Status: func(context.Context, pkix.OCSPCertID) (*ocsp.CertificateStatus, error) {
			return &ocsp.CertificateStatus{Status: pkix.OCSPGood}, nil
		}}
	respond := func(ctx context.Context, request []byte) ([]byte, error) {
		return responder.Respond(ctx, request, time.Time{})
	}
	if err := checkRevocation(ctx, server.Certificate, a.ca.Certificate, respond); err != nil {
		t.Fatal(err)
	}

	tsa := must(a.ca.IssueTimeStamping("Example TSA"))
	service := &tsp.Authority{PKIXCertificate: tsa.Certificate, Key: tsa.PrivateKey,
		TSAPolicy: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}}
	send := func(_ context.Context, request []byte) ([]byte, error) { return service.Respond(request, time.Now()) }
	if err := stamp(ctx, []byte("contract"), roots, []*pkix.CRL{a.crl}, send); err != nil {
		t.Fatal(err)
	}
}

func TestXML(t *testing.T) {
	a := newAuthority()
	if err := signXML(must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))); err != nil {
		t.Fatal(err)
	}
	err := signXAdES(context.Background(), []byte("<invoice><total>100</total></invoice>"), a.signer(),
		[]*x509.Certificate{a.root}, []*pkix.CRL{a.crl})
	if err != nil {
		t.Fatal(err)
	}
}

func TestFiles(t *testing.T) {
	id := must(age.GenerateIdentity())
	var sealed bytes.Buffer
	if err := sealFile(&sealed, strings.NewReader("attack at dawn"), id.Recipient()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "plan")
	if err := openFile(path, bytes.NewReader(sealed.Bytes()[:sealed.Len()-1]), id); !errors.Is(err, onecrypto.ErrTampered) {
		t.Fatal(err)
	}
	if left := must(os.ReadDir(filepath.Dir(path))); len(left) != 0 {
		t.Fatal("output left behind")
	}
	if err := openFile(path, &sealed, id); err != nil {
		t.Fatal(err)
	}

	if err := signRelease([]byte("release")); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	line := append([]byte("alice@example.com "), must(sshkey.NewPublicKey(public)).MarshalAuthorizedKey()...)
	if err := signSSH([]byte("release"), private, line); err != nil {
		t.Fatal(err)
	}

	read := func(name string) []byte { return must(os.ReadFile("../sigstore/testdata/" + name)) }
	err = checkBundle(read("happy-path-v0.3/bundle.sigstore.json"), read("a.txt"), read("public-good.json"),
		"https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/"+
			".github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main")
	if err != nil {
		t.Fatal(err)
	}
}

// There is no agent here: building it is the check.
var _ = signWithAgent

func TestOptionsAndErrors(t *testing.T) {
	a := newAuthority()
	signer := a.signer()
	certificate := must(signer.Certificate.X509())
	message, err := signInTwoSteps([]byte("Hello."), certificate, func(digest []byte, hash crypto.Hash) ([]byte, error) {
		return signer.PrivateKey.Sign(rand.Reader, digest, hash)
	})
	if err != nil {
		t.Fatal(err)
	}
	options, err := strictOptions([]*x509.Certificate{a.root})
	if err != nil {
		t.Fatal(err)
	}
	options.CRLs = []*pkix.CRL{a.crl}
	_, err = cms.VerifyDetached(bytes.NewReader(message), strings.NewReader("Hello."), options)
	if got := describe(err); got != "ok" {
		t.Fatal(got, err)
	}
	options.CRLs = nil
	_, err = cms.VerifyDetached(bytes.NewReader(message), strings.NewReader("Hello."), options)
	if got := describe(err); got != "revocation not checked" {
		t.Error(got, err)
	}
	var fips *policy.FIPSError
	if _, err := fipsPolicy(); err != nil && !errors.As(err, &fips) {
		t.Error(err)
	}
}

// Every Go block of the guide is a run of lines of this file, indentation
// aside.
func TestGuideQuotesThisFile(t *testing.T) {
	flat := func(s string) string {
		lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
		for i, l := range lines {
			lines[i] = strings.TrimLeft(l, "\t ")
		}
		return "\n" + strings.Trim(strings.Join(lines, "\n"), "\n") + "\n"
	}
	source := flat(string(must(os.ReadFile("guide_test.go"))))
	parts := strings.Split(string(must(os.ReadFile("guide.md"))), "```go\n")
	if len(parts) < 2 {
		t.Fatal("no code in the guide")
	}
	for i, part := range parts[1:] {
		block, _, ok := strings.Cut(part, "```")
		if !ok || !strings.Contains(source, flat(block)) {
			t.Errorf("block %d of guide.md is not in guide_test.go:\n%s", i+1, block)
		}
	}
}
