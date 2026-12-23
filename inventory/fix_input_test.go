package inventory

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/sshkey"
)

// Force goes on with a broken original, but never has a CA certify the names a
// stranger chose.
func TestForceDoesNotCertifyStrangers(t *testing.T) {
	dir := t.TempDir()
	ca := issue(t, "CA", nil, true)
	friend := issue(t, "friend", nil, false)
	stranger := issue(t, "chief", nil, false, usages(t, x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign,
		asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9})...)
	content := []byte("content\n")
	signed := func(p *pair) string {
		m, err := cms.SignBytes(content, []cms.Signer{signer(t, p)}, &cms.SignOptions{Detached: true})
		if err != nil {
			t.Fatal(err)
		}
		return put(t, dir, p.cert.Subject.String()+".p7s", m)
	}
	q := Request{Verb: ReSign, Path: signed(stranger), Content: put(t, dir, "content", []byte("altered\n")),
		Target: "ml-dsa-44", AllowUnencryptedKey: true, Force: "line endings changed",
		CACertificate: put(t, dir, "ca.pem", ca.cert.PEM()), CAKey: put(t, dir, "ca.key", keyPEM(t, ca.key, "")),
		VerifyCertificates: []string{put(t, dir, "friend.pem", friend.cert.PEM())}}
	refused(t, dir, q, InvalidOriginal)
	// A good signature by somebody nobody vouches for is no better.
	q.Content = put(t, dir, "good", content)
	refused(t, dir, q, InvalidOriginal)
	// Nor is a broken one by somebody who is vouched for.
	q.Path, q.Content = signed(friend), filepath.Join(dir, "content")
	refused(t, dir, q, InvalidOriginal)
	q.Content, q.Out = filepath.Join(dir, "good"), filepath.Join(dir, "vouched.p7s")
	r := fix(t, q)
	if report := strings.Join(r.Report, "\n"); !strings.Contains(report, `takes the names of the signer "CN=friend"`) {
		t.Fatal("whose names were taken is not said:", report)
	}
}

// A BEGIN line inside a DER structure is not a block of the file.
func TestNoPEMInsideBinary(t *testing.T) {
	dir := t.TempDir()
	alice := issue(t, "alice", nil, false)
	stranger := issue(t, "stranger", nil, false)
	org := issue(t, "organisation", nil, false)
	sign := func(content []byte, p *pair) []byte {
		m, err := cms.SignBytes(content, []cms.Signer{signer(t, p)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	inner := pem.EncodeToMemory(&pem.Block{Type: "CMS", Bytes: sign([]byte("OLD: pay 100\n"), alice)})
	outer := sign(append([]byte("quoted:\n"), inner...), stranger)
	q := Request{Verb: ReSign, Path: put(t, dir, "outer.p7m", outer), Replace: true,
		SignerCertificate: put(t, dir, "org.pem", org.cert.PEM()), SignerKey: put(t, dir, "org.key", keyPEM(t, org.key, "")),
		VerifyCertificates: []string{put(t, dir, "alice.pem", alice.cert.PEM())}}
	refused(t, dir, q, InvalidOriginal)
	// The block by itself is a message file.
	q.Path = put(t, dir, "inner.pem", inner)
	fix(t, q)

	// The same for the certificate that is reissued.
	_, ca, _, r := withCA(t)
	held := issue(t, "outer", ca, false, pkix.Extension{ID: asn1.ObjectIdentifier{2, 5, 29, 17},
		Value: alternativeName(t, "\n"+string(issue(t, "inner", ca, false).cert.PEM()))})
	r.Path = put(t, filepath.Dir(r.Path), "outer.cer", held.cert.Raw)
	if got := readCertificate(t, fix(t, r).Files[0]).Subject.String(); got != "CN=outer" {
		t.Fatal("reissued", got)
	}

}

// Nor does a DER certificate that the caller vouches with yield another one.
func TestNoPEMInsideVoucher(t *testing.T) {
	dir := t.TempDir()
	org := issue(t, "organisation", nil, false)
	rogue := issue(t, "rogue CA", nil, true)
	partner := issue(t, "partner", nil, false, pkix.Extension{ID: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
		Value: append([]byte{0x04, 0x82, byte(len(rogue.cert.PEM()) + 1>>8), byte(len(rogue.cert.PEM()) + 1), '\n'}, rogue.cert.PEM()...)})
	leaf := issue(t, "leaf", rogue, false)
	signed, err := cms.SignBytes([]byte("content"), []cms.Signer{signer(t, leaf)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	q := Request{Verb: ReSign, Path: put(t, dir, "leaf.p7m", signed), Replace: true,
		SignerCertificate: put(t, dir, "org.pem", org.cert.PEM()), SignerKey: put(t, dir, "org.key", keyPEM(t, org.key, "")),
		VerifyCertificates: []string{put(t, dir, "partner.cer", partner.cert.Raw)}}
	refused(t, dir, q, InvalidOriginal)
	q.VerifyCertificates = []string{put(t, dir, "rogue.pem", append([]byte("Certificate:\n    Data: ...\n"), rogue.cert.PEM()...))}
	fix(t, q)

}

// alternativeName is a subjectAltName with one rfc822Name.
func alternativeName(t *testing.T, name string) []byte {
	t.Helper()
	value, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: []byte(name)}})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// unhashed adds a private-use subpacket to the unhashed area of a signature
// packet, which leaves the signature valid (RFC 9580 5.2.3).
func unhashed(t *testing.T, signature, content []byte) []byte {
	t.Helper()
	packets, err := packet.Parse(signature, Request{}.Limits)
	if err != nil || len(packets) != 1 || signature[0]&0xc0 != 0xc0 {
		t.Fatal("want one new-format packet", err)
	}
	header := 2
	switch {
	case signature[1] >= 192 && signature[1] < 224:
		header = 3
	case signature[1] == 255:
		header = 6
	}
	body := signature[header:]
	width := 2
	if body[0] == 6 {
		width = 4
	}
	count := func(b []byte) int {
		n := 0
		for _, c := range b[:width] {
			n = n<<8 | int(c)
		}
		return n
	}
	at := 4 + width + count(body[4:])
	end := at + width + count(body[at:])
	sub := binary.BigEndian.AppendUint32([]byte{255}, uint32(len(content)+1))
	sub = append(append(sub, 101), content...)
	length := binary.BigEndian.AppendUint32(nil, uint32(count(body[at:])+len(sub)))[4-width:]
	out := append(append([]byte{}, body[:at]...), length...)
	out = append(append(append(out, body[at+width:end]...), sub...), body[end:]...)
	return append(binary.BigEndian.AppendUint32([]byte{signature[0], 255}, uint32(len(out))), out...)
}

// The signatures kept are the ones that were verified.
func TestReSignPGPKeepsWhatWasVerified(t *testing.T) {
	dir := t.TempDir()
	_, trusted := newPGPKey(t, "trusted")
	_, stranger := newPGPKey(t, "stranger")
	nextSecret, _ := newPQPGPKey(t, "organisation")
	content := []byte("signed note\n")
	sign := func(c *openpgp.Certificate, armor bool) []byte {
		var b bytes.Buffer
		if err := openpgp.SignDetached(&b, bytes.NewReader(content), []openpgp.Signer{{Certificate: c}},
			&openpgp.SignOptions{Time: fixTime, Armor: armor}); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	certificate, err := trusted.WithoutSecrets()
	if err != nil {
		t.Fatal(err)
	}
	public, err := certificate.Armored()
	if err != nil {
		t.Fatal(err)
	}
	crafted := unhashed(t, sign(trusted, false), append([]byte("\n"), sign(stranger, true)...))
	q := Request{Verb: ReSign, Path: put(t, dir, "c.sig", crafted), Content: put(t, dir, "c.txt", content),
		SignerKey: put(t, dir, "org.asc", nextSecret), VerifyCertificates: []string{put(t, dir, "trusted.asc", public)}}
	r := fix(t, q)
	out := readFile(t, r.Files[0])
	if !bytes.HasPrefix(out, crafted) {
		t.Fatal("the verified signature is not kept")
	}
	if _, err := openpgp.VerifyDetached(bytes.NewReader(out), bytes.NewReader(content),
		&openpgp.VerifyOptions{Signers: openpgp.Keyring{trusted}, Time: fixTime}); err != nil {
		t.Fatal(err)
	}
}

// A certificate that expired moves the date of its own signatures only.
func TestReSignPDFExpiry(t *testing.T) {
	dir := t.TempDir()
	org := issue(t, "organisation", nil, false)
	current := issue(t, "current", nil, false)
	// Valid until a year before the others.
	old := issue(t, "old", nil, false)
	expiry := fixTime.AddDate(0, -1, 0)
	expired := *old.cert
	expired.NotAfter = expiry
	weak := errors.New("refused today")
	for name, c := range map[string]struct {
		currentFails bool
		ok           bool
	}{"only the expired one fails": {false, true}, "the current one fails today too": {true, false}} {
		signed := false
		q := Request{Verb: ReSign, Path: put(t, dir, fmt.Sprint(c.ok, ".pdf"), []byte("%PDF-1.7\n")), Time: fixTime,
			SignerCertificate: put(t, dir, "org.pem", org.cert.PEM()), SignerKey: put(t, dir, "org.key", keyPEM(t, org.key, "")),
			VerifyCertificates: []string{put(t, dir, "old.pem", old.cert.PEM()), put(t, dir, "current.pem", current.cert.PEM())},
			PDF: &PDF{
				Verify: func(_ context.Context, _ []byte, o *PDFVerifyOptions) ([]PDFSignature, error) {
					found := []PDFSignature{{Certificate: &expired}, {Certificate: current.cert}}
					var err error
					if o.Time.After(expiry) {
						found[0].Err, err = weak, weak
						if c.currentFails {
							found[1].Err = weak
						}
					}
					return found, err
				},
				Sign: func(_ context.Context, data []byte, _ cms.Signer, _ *PDFSignOptions) ([]byte, error) {
					signed = true
					return append(data, '+'), nil
				},
			}}
		// acceptSigner compares the certificate by its octets.
		r, err := Fix(context.Background(), q)
		if (err == nil) != c.ok || signed != c.ok {
			t.Fatalf("%s: signed %v, %v", name, signed, err)
		}
		if c.ok && !strings.Contains(strings.Join(r.Report, "\n"),
			"signature 1 is judged as of "+expiry.Format(time.DateOnly)) {
			t.Fatal(r.Report)
		}
	}
}

// order plays an authority that certifies what it is asked to.
func order(t *testing.T, ca *pair, orders *int, refuseFirst error) func(context.Context, *ACMEOrder) ([]*x509.Certificate, error) {
	return func(_ context.Context, o *ACMEOrder) ([]*x509.Certificate, error) {
		*orders++
		if *orders == 1 && refuseFirst != nil {
			return nil, refuseFirst
		}
		request, err := pkix.ParseRequest(o.Request, nil)
		if err != nil {
			t.Fatal(err)
		}
		made, err := pkix.CreateCertificate(&pkix.CertificateTemplate{PublicKey: request.PublicKey,
			NotBefore: fixTime, NotAfter: fixTime.AddDate(0, 3, 0)}, ca.cert, ca.key, nil)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(made.Raw)
		if err != nil {
			t.Fatal(err)
		}
		return []*x509.Certificate{c}, nil
	}
}

// acmeRequest is a reissue of a certificate for host.example through an
// authority that certifies what it is asked to.
func acmeRequest(t *testing.T) (q Request, ca *pair, orders *int) {
	dir := t.TempDir()
	ca = issue(t, "CA", nil, true)
	name, err := pkix.SubjectAltNameExtension([]pkix.GeneralName{{Kind: pkix.DNSName, Text: "host.example"}})
	if err != nil {
		t.Fatal(err)
	}
	leaf := issue(t, "host.example", ca, false, name)
	orders = new(int)
	a := &ACME{DirectoryURL: "https://ca.example/directory", Webroot: t.TempDir(), AgreeToTerms: true,
		Order: order(t, ca, orders, nil)}
	return Request{Verb: Reissue, Path: put(t, dir, "host.pem", leaf.cert.PEM()), ACME: a, Target: "ml-dsa-44",
		AllowUnencryptedKey: true, Time: fixTime}, ca, orders
}

// A certificate that a list turned up has to be vouched for.
func TestReissueACMEListed(t *testing.T) {
	q, ca, orders := acmeRequest(t)
	dir := filepath.Dir(q.Path)
	q.listed = true
	refused(t, dir, q, InvalidOriginal)
	if *orders != 0 {
		t.Fatal("ordered", *orders)
	}
	q.VerifyCertificates = []string{put(t, dir, "ca.pem", ca.cert.PEM())}
	fix(t, q)
}

// Nothing is ordered for files that could not be written.
func TestReissueACMEOutput(t *testing.T) {
	q, _, orders := acmeRequest(t)
	dir := filepath.Dir(q.Path)
	q.Out = filepath.Join(dir, "missing", "new.pem")
	refused(t, dir, q, MissingInput)
	if os.Geteuid() > 0 {
		closed := filepath.Join(dir, "closed")
		if err := os.Mkdir(closed, 0o500); err != nil {
			t.Fatal(err)
		}
		q.Out, q.Apply = closed, true
		if _, err := Fix(context.Background(), q); err == nil {
			t.Fatal("wrote into a closed directory")
		}
	}
	if *orders != 0 {
		t.Fatal("ordered", *orders)
	}
}

// A dry run says what -apply would be refused for, and a fallback shows what
// the authority said.
func TestReissueACMEReport(t *testing.T) {
	q, ca, orders := acmeRequest(t)
	for want, change := range map[string]func(*ACME){
		"terms of service": func(a *ACME) { a.AgreeToTerms = false },
		"no web root":      func(a *ACME) { a.Webroot = "" },
	} {
		changed := *q.ACME
		change(&changed)
		dry := q
		dry.ACME = &changed
		r, err := Fix(context.Background(), dry)
		if err != nil || !strings.Contains(strings.Join(r.Report, "\n"), "applying would be refused: ") ||
			!strings.Contains(strings.Join(r.Report, "\n"), want) {
			t.Fatal(want, err)
		}
	}
	q.ACME.Order = order(t, ca, orders, fmt.Errorf("%w: badCSR: the names are too long", ErrKeyRefused))
	q.Target = ""
	r := fix(t, q)
	if report := strings.Join(r.Report, "\n"); !strings.Contains(report, "the names are too long") {
		t.Fatal(report)
	}
}

// A message file is signed again as a whole or not at all.
func TestMessageFileIsOneBlock(t *testing.T) {
	dir := t.TempDir()
	alice := issue(t, "alice", nil, false)
	org := issue(t, "organisation", nil, false)
	m, err := cms.SignBytes([]byte("pay 100\n"), []cms.Signer{signer(t, alice)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	block := string(pem.EncodeToMemory(&pem.Block{Type: "CMS", Bytes: m}))
	q := Request{Verb: ReSign, Replace: true,
		SignerCertificate: put(t, dir, "org.pem", org.cert.PEM()), SignerKey: put(t, dir, "org.key", keyPEM(t, org.key, "")),
		VerifyCertificates: []string{put(t, dir, "alice.pem", alice.cert.PEM())}}
	damaged := strings.Replace(block, "-----BEGIN CMS-----\n", "-----BEGIN CMS-----\n!\n", 1)
	for name, file := range map[string]string{
		"quoted":  "From: stranger@example.org\n\nSee below.\n" + block,
		"before":  "a comment\n" + block,
		"after":   block + "and more\n",
		"twice":   block + block,
		"damaged": damaged + block,
		"headers": strings.Replace(block, "-----BEGIN CMS-----\n", "-----BEGIN CMS-----\nComment: x\n\n", 1),
	} {
		q.Path = put(t, dir, name+".pem", []byte(file))
		refused(t, dir, q, UnsupportedInput)
	}
	q.Path = put(t, dir, "spaced.pem", []byte("\ufeff\r\n \n"+block+"\n\t\n"))
	fix(t, q)
}

// What a fix writes replaces the file, so an armored block that does not stand
// alone in it is left as it is.
func TestFixArmorAmongOtherText(t *testing.T) {
	dir := t.TempDir()
	secret, key := newPGPKey(t, "old")
	newKey, _ := newPQPGPKey(t, "new")
	var message, signature bytes.Buffer
	if err := openpgp.Encrypt(&message, strings.NewReader("secret"), openpgp.Keyring{key}, &openpgp.EncryptOptions{Armor: true}); err != nil {
		t.Fatal(err)
	}
	content := []byte("signed note\n")
	if err := openpgp.SignDetached(&signature, bytes.NewReader(content), []openpgp.Signer{{Certificate: key}},
		&openpgp.SignOptions{Time: fixTime, Armor: true}); err != nil {
		t.Fatal(err)
	}
	oldKey, next := put(t, dir, "old.asc", secret), put(t, dir, "new.asc", newKey)
	for name, c := range map[string]struct {
		block []byte
		q     Request
	}{
		"rotate":  {secret, Request{Verb: Rotate, Time: fixTime}},
		"encrypt": {message.Bytes(), Request{Verb: ReEncrypt, Key: oldKey, Recipients: []string{next}}},
		"sign": {signature.Bytes(), Request{Verb: ReSign, Time: fixTime, Content: put(t, dir, "note", content),
			SignerKey: next, VerifyCertificates: []string{oldKey}}},
	} {
		block := string(c.block)
		for where, file := range map[string]string{
			"before":  "A note.\n" + block,
			"after":   block + "A note.\n",
			"marked":  "\ufeffA note.\n" + block,
			"twice":   block + block,
			"cleared": "-----BEGIN PGP SIGNED MESSAGE-----\n\nA note.\n" + block,
		} {
			q := c.q
			q.Path = put(t, dir, name+"-"+where, []byte(file))
			refused(t, dir, q, UnsupportedInput)
		}
		q := c.q
		q.Path = put(t, dir, name+"-spaced", []byte("\ufeff\r\n \n"+block+"\n\t\n"))
		t.Log(name)
		if r := fix(t, q); len(r.Files) == 0 {
			t.Error(name, "white space around the block: nothing written", r.Report)
		}
	}
}

// A cleartext signed message keeps its text octet for octet (RFC 9580 7).
func TestReSignCleartext(t *testing.T) {
	dir := t.TempDir()
	secret, old := newPGPKey(t, "old")
	_, stranger := newPGPKey(t, "stranger")
	nextSecret, next := newPQPGPKey(t, "new")
	sign := func(text string, by ...*openpgp.Certificate) string {
		var signers []openpgp.Signer
		for _, c := range by {
			signers = append(signers, openpgp.Signer{Certificate: c})
		}
		var b bytes.Buffer
		if err := openpgp.SignCleartext(&b, strings.NewReader(text), signers, &openpgp.SignOptions{Time: fixTime.AddDate(0, 0, -1)}); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	oldKey := put(t, dir, "old.asc", secret)
	q := Request{Verb: ReSign, Time: fixTime, SignerKey: put(t, dir, "new.asc", nextSecret), VerifyCertificates: []string{oldKey}}
	plain := sign("- dashed\nFrom here\n-----BEGIN PGP SIGNATURE-----\nlast\n\n", old)
	bodyOf := func(m string) string {
		_, text, _ := clearParts([]byte(m))
		return string(text)
	}
	for name, m := range map[string]string{
		"plain":    plain,
		"crlf":     strings.ReplaceAll(plain, "\n", "\r\n"),
		"spaces":   strings.Replace(plain, "last\n", "last \t \n", 1),
		"unended":  strings.TrimRight(plain, "\n"),
		"marked":   "\ufeff\n" + plain + "\n \n",
		"empty":    sign("", old),
		"no break": sign("one line", old),
	} {
		for _, replace := range []bool{false, true} {
			c := q
			c.Replace = replace
			c.Path = put(t, dir, fmt.Sprint(name, replace), []byte(m))
			r := fix(t, c)
			out := string(readFile(t, r.Files[0]))
			if bodyOf(out) != bodyOf(string(cleartext([]byte(m)))) {
				t.Errorf("%s: text %q", name, out)
			}
			if name == "crlf" && strings.Count(out, "\n") != strings.Count(out, "\r\n") {
				t.Errorf("%s: line ends %q", name, out)
			}
			for who, key := range map[string]*openpgp.Certificate{"new": next, "old": old} {
				_, err := openpgp.VerifyCleartext(io.Discard, strings.NewReader(out), &openpgp.VerifyOptions{Signers: openpgp.Keyring{key}, Time: fixTime})
				if want := who == "new" || !replace; (err == nil) != want {
					t.Errorf("%s, replace %v, %s: %v", name, replace, who, err)
				}
			}
		}
	}
	altered := strings.Replace(plain, "last", "lost", 1)
	for name, c := range map[string]struct {
		message string
		want    Failure
	}{
		"altered":  {altered, InvalidOriginal},
		"stranger": {sign("note\n", stranger), InvalidOriginal},
		"beside":   {sign("note\n", old, stranger), InvalidOriginal},
		"before":   {"A note.\n" + plain, UnsupportedInput},
		"after":    {plain + "A note.\n", UnsupportedInput},
		"twice":    {plain + plain, UnsupportedInput},
		"header":   {strings.Replace(plain, "\n\n", "\nComment: x\n\n", 1), UnsupportedInput},
	} {
		d := q
		d.Path = put(t, dir, name, []byte(c.message))
		refused(t, dir, d, c.want)
	}
	// Force does not leave a signature that does not verify in the result.
	forced := q
	forced.Force, forced.Path = "approved", put(t, dir, "forced", []byte(altered))
	refused(t, dir, forced, UnsupportedInput)
	forced.Replace = true
	fix(t, forced)
}

// Rotating a key file replaces the whole of it, so a file that holds more than
// the key is refused: the rest would be lost.
func TestRotateKeyAmongOtherText(t *testing.T) {
	dir := t.TempDir()
	openSSH, err := sshkey.MarshalPrivateKey(newECDSA(t), "user@example", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The curve as "openssl ecparam -genkey" writes it ahead of the key.
	parameters := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7}})
	sec1, err := x509.MarshalECPrivateKey(newECDSA(t))
	if err != nil {
		t.Fatal(err)
	}
	ec := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})
	certificate := string(issue(t, "beside", nil, false).cert.PEM())
	for name, key := range map[string]string{"openssh": string(openSSH), "pkcs8": string(keyPEM(t, newECDSA(t), "")), "sec1": string(ec)} {
		for where, file := range map[string]string{
			"before":      "A note.\n" + key,
			"after":       key + "A note.\n",
			"marked":      "\ufeffA note.\n" + key,
			"twice":       key + key,
			"certificate": key + certificate,
			"following":   certificate + key,
			"damaged":     "-----BEGIN NOTE-----\n" + key,
		} {
			q := Request{Verb: Rotate, Path: put(t, dir, name+"-"+where, []byte(file)), AllowUnencryptedKey: true}
			refused(t, dir, q, UnsupportedInput)
		}
		q := Request{Verb: Rotate, Path: put(t, dir, name+"-spaced", []byte("\r\n \n"+key+"\n\t\n")), AllowUnencryptedKey: true}
		if r := fix(t, q); len(r.Files) != 2 {
			t.Error(name, "white space around the block:", r.Files)
		}
	}
	// The parameters name the curve of the key that follows and hold nothing else.
	q := Request{Verb: Rotate, Path: put(t, dir, "ecparam", append(parameters, ec...)), AllowUnencryptedKey: true}
	fix(t, q)
	// The older encrypted form has headers inside its block.
	legacy, err := os.ReadFile("../pkcs8/testdata/p256.dek.pem")
	if err != nil {
		t.Fatal(err)
	}
	fix(t, Request{Verb: Rotate, Path: put(t, dir, "legacy", legacy), Password: []byte("secret")})
}
