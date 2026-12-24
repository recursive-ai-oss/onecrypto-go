package openpgp_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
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
	verify := func(signature string) error {
		_, err := openpgp.VerifyDetached(strings.NewReader(signature), strings.NewReader(content),
			&openpgp.VerifyOptions{Signers: openpgp.Keyring{key}})
		return err
	}
	for name, signature := range map[string]string{
		"alone": s, "text around": "Hello,\n" + strings.Repeat("x", 9000) + "\n\n" + s + "bye",
		"CRLF": strings.ReplaceAll(s, "\n", "\r\n"), "twice": s + s,
	} {
		if err := verify(signature); err != nil {
			t.Error(name, err)
		}
	}
	for name, signature := range map[string]string{
		"cleartext": c, "cleartext with other text": strings.Replace(c, "pay 100", "pay 999", 1),
		"text before cleartext": "Hello,\n\n" + c, "indented cleartext header": "  " + c,
		"cleartext after": s + c, "message": m, "message after": s + m, "message before": m + s,
		"message armor": strings.ReplaceAll(s, "PGP SIGNATURE", "PGP MESSAGE"), "no block": "Hello\n",
	} {
		if err := verify(signature); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, err)
		}
	}
}
