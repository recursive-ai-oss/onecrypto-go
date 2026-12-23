package inventory

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/sshkey"
)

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
