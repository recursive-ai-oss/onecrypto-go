package openpgp_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// A detached signature is signatures and nothing else that could be taken for
// what they are over.
func TestDetachedSignatureInput(t *testing.T) {
	key, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"Ann <ann@example.org>"}})
	if err != nil {
		t.Fatal(err)
	}
	content := "pay 100\n"
	signers := []openpgp.Signer{{Certificate: key}}
	var sig, clear, message bytes.Buffer
	if err := openpgp.SignDetached(&sig, strings.NewReader(content), signers, &openpgp.SignOptions{Armor: true, Text: true}); err != nil {
		t.Fatal(err)
	}
	if err := openpgp.SignCleartext(&clear, strings.NewReader(content), signers, nil); err != nil {
		t.Fatal(err)
	}
	if err := openpgp.Sign(&message, strings.NewReader("pay 999\n"), signers, &openpgp.SignOptions{Armor: true}); err != nil {
		t.Fatal(err)
	}
	s, c, m := sig.String(), clear.String(), message.String()
	pad := func(file, kind string) string {
		header := "-----BEGIN PGP " + kind + "-----"
		return strings.Replace(file, header, header+strings.Repeat(" \t", 6000), 1)
	}
	verify := func(signature string) error {
		_, err := openpgp.VerifyDetached(strings.NewReader(signature), strings.NewReader(content),
			&openpgp.VerifyOptions{Signers: openpgp.Keyring{key}})
		return err
	}
	for name, signature := range map[string]string{
		"alone": s, "text around": "Hello,\n" + strings.Repeat("x", 9000) + "\n\n" + s + "bye",
		"CRLF": strings.ReplaceAll(s, "\n", "\r\n"), "twice": s + s, "padded signature header": pad(s, "SIGNATURE") + pad(s, "SIGNATURE"),
		"long line that only begins as a header": "-----BEGIN PGP MESSAGE-----" + strings.Repeat(" ", 9000) + "x\n" + s,
	} {
		if err := verify(signature); err != nil {
			t.Error(name, err)
		}
	}
	for name, signature := range map[string]string{
		"cleartext": c, "cleartext with other text": strings.Replace(c, "pay 100", "pay 999", 1),
		"text before cleartext": "Hello,\n\n" + c, "indented cleartext header": "  " + c,
		"cleartext after": s + c, "message": m, "message after": s + m, "message before": m + s,
		"padded cleartext header before": pad(c, "SIGNED MESSAGE") + s,
		"padded cleartext header after":  s + pad(c, "SIGNED MESSAGE"),
		"padded message header before":   pad(m, "MESSAGE") + s, "padded message header after": s + pad(m, "MESSAGE"),
		"NUL after a header":        s + strings.Replace(m, "MESSAGE-----\n", "MESSAGE-----\x00x\n", 1),
		"NUL after a padded header": s + strings.Replace(pad(c, "SIGNED MESSAGE"), " \t\n", " \t\x00x\n", 1),
		"message between":           s + m + s, "truncated second block": s + s[:len(s)/2],
		"empty second block": s + "-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n",
		"message armor":      strings.ReplaceAll(s, "PGP SIGNATURE", "PGP MESSAGE"), "no block": "Hello\n",
	} {
		if err := verify(signature); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, err)
		}
	}
}

// The signatures of every block count: any can be the trusted one, and
// AllSignatures requires them all.
func TestDetachedSignatureBlocks(t *testing.T) {
	generate := func(name string) *openpgp.Certificate {
		key, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{name}})
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	ann, bob := generate("Ann"), generate("Bob")
	block := func(key *openpgp.Certificate, content string) string {
		var sig bytes.Buffer
		if err := openpgp.SignDetached(&sig, strings.NewReader(content), []openpgp.Signer{{Certificate: key}},
			&openpgp.SignOptions{Armor: true}); err != nil {
			t.Fatal(err)
		}
		return sig.String()
	}
	verify := func(signature string, o openpgp.VerifyOptions) (*openpgp.Result, error) {
		return openpgp.VerifyDetached(strings.NewReader(signature), strings.NewReader("pay 100"), &o)
	}
	trustBob := openpgp.VerifyOptions{Signers: openpgp.Keyring{bob}}
	res, err := verify(block(ann, "pay 100")+"and\n"+block(bob, "pay 100"), trustBob)
	if err != nil || len(res.Signatures) != 2 {
		t.Fatal("trusted signer second:", err)
	}
	bad := block(bob, "pay 100") + block(ann, "pay 999")
	both := openpgp.VerifyOptions{Signers: openpgp.Keyring{ann, bob}, AllSignatures: true}
	if _, err := verify(bad, both); !errors.Is(err, onecrypto.ErrTampered) {
		t.Error("bad second block:", err)
	}
	if _, err := verify(block(bob, "pay 100")+block(ann, "pay 100"), both); err != nil {
		t.Error("all good:", err)
	}
	one := policy.Standard()
	one.Limits.MaxSigners = 1
	if _, err := verify(bad, openpgp.VerifyOptions{Signers: trustBob.Signers, Policy: one}); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error("signer limit over two blocks:", err)
	}
}

// Senders append their key to a signature. It is passed over: it neither makes
// a signature count nor hides another block.
func TestDetachedSignatureWithKey(t *testing.T) {
	generate := func(name string) (*openpgp.Certificate, string) {
		key, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{name}})
		if err != nil {
			t.Fatal(err)
		}
		var public bytes.Buffer
		w, err := packet.NewArmorWriter(&public, packet.ArmorPublicKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := key.WriteTo(w); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return key, public.String()
	}
	ann, annKey := generate("Ann")
	bob, bobKey := generate("Bob")
	sign := func(key *openpgp.Certificate) string {
		var sig bytes.Buffer
		if err := openpgp.SignDetached(&sig, strings.NewReader("pay 100"), []openpgp.Signer{{Certificate: key}},
			&openpgp.SignOptions{Armor: true}); err != nil {
			t.Fatal(err)
		}
		return sig.String()
	}
	verify := func(signature string) (*openpgp.Result, error) {
		return openpgp.VerifyDetached(strings.NewReader(signature), strings.NewReader("pay 100"),
			&openpgp.VerifyOptions{Signers: openpgp.Keyring{ann}})
	}
	s := sign(ann)
	for signature, keys := range map[string]int{s: 0, s + annKey: 1, s + annKey + s + bobKey: 2} {
		if res, err := verify(signature); err != nil || res.IgnoredKeyBlocks != keys {
			t.Errorf("%d keys: %+v, %v", keys, res, err)
		}
	}
	var marked bytes.Buffer
	w, err := packet.NewArmorWriter(&marked, packet.ArmorPublicKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("\xca\x03PGP")); err != nil { // a marker packet
		t.Fatal(err)
	}
	if _, err := ann.WriteTo(w); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if res, err := verify(s + marked.String()); err != nil || res.IgnoredKeyBlocks != 1 {
		t.Errorf("marker before the key: %+v, %v", res, err)
	}
	if _, err := verify(sign(bob) + bobKey); err == nil {
		t.Error("a key in the signature file was trusted")
	}
	var message bytes.Buffer
	if err := openpgp.Sign(&message, strings.NewReader("pay 999"), []openpgp.Signer{{Certificate: ann}},
		&openpgp.SignOptions{Armor: true}); err != nil {
		t.Fatal(err)
	}
	for name, signature := range map[string]string{
		"key before": annKey + s, "message after a key": s + annKey + message.String(),
		"message inside a key block":  s + strings.Replace(annKey, "\n\n", "\n\n"+message.String(), 1),
		"message labelled as a key":   s + strings.ReplaceAll(message.String(), "PGP MESSAGE", "PGP PUBLIC KEY BLOCK"),
		"signature labelled as a key": s + strings.ReplaceAll(s, "PGP SIGNATURE", "PGP PUBLIC KEY BLOCK"),
		"key cut short":               s + annKey[:len(annKey)/2],
		"private key":                 s + strings.ReplaceAll(annKey, "PUBLIC", "PRIVATE"),
	} {
		if _, err := verify(signature); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, err)
		}
	}
}
