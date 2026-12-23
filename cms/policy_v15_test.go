package cms_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"slices"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/policy"
)

// DecryptOptions.Policy decides whether RSA PKCS #1 v1.5 key transport is
// read, and Standard says that it was.
func TestPolicyDecidesPKCS1v15(t *testing.T) {
	fips := policy.Standard()
	fips.FIPS = true
	if os.Getenv("CMS_FIPS_CHILD") != "" {
		refusesPKCS1v15(t, "FIPS", fips)
		return
	}
	refusesPKCS1v15(t, "Strict", policy.Strict())
	refusesPKCS1v15(t, "CNSA2", policy.CNSA2())
	// A policy that reads CBC and not PKCS #1 v1.5 refuses both messages for
	// the key transport.
	noV15 := policy.Standard()
	noV15.Rules[policy.RSAPKCS1v15Encryption] = policy.Rule{Reason: "test"}
	noV15.FIPS = false
	for _, name := range []string{"rsa-v15-aes-256-cbc", "rsa-v15-aes-256-gcm"} {
		_, _, err := cms.DecryptBytes(read(t, "encrypted/"+name+".der"), []cms.RecipientKey{recipientKey(t, "rsa")}, &cms.DecryptOptions{AllowUnauthenticated: true, Policy: noV15})
		var refused *policy.Error
		if !errors.As(err, &refused) || refused.Decision.Algorithm != policy.RSAPKCS1v15Encryption {
			t.Error(name, err)
		}
	}

	key := []cms.RecipientKey{recipientKey(t, "rsa")}
	flagged := func(d policy.Decision) bool { return d.Algorithm == policy.RSAPKCS1v15Encryption }
	for _, name := range []string{"rsa-v15-aes-256-cbc", "rsa-v15-aes-256-gcm"} {
		_, res, err := cms.DecryptBytes(read(t, "encrypted/"+name+".der"), key, cbc)
		if err != nil || !slices.ContainsFunc(res.Warnings, flagged) {
			t.Error(name, "under Standard:", err)
		}
	}
	_, res, err := cms.DecryptBytes(read(t, "encrypted/rsa-oaep-sha256.der"), key, cbc)
	if err != nil || slices.ContainsFunc(res.Warnings, flagged) {
		t.Error("OAEP:", err)
	}

	// VerifyAuthenticated reads recipients the same way.
	to := []cms.Recipient{{Certificate: key[0].Certificate, PKCS1v15: true}}
	sealed, err := cms.AuthenticateBytes([]byte("x"), to, nil)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := cms.VerifyAuthenticated(nil, bytes.NewReader(sealed), key, nil)
	if err != nil || !slices.ContainsFunc(checked.Warnings, flagged) {
		t.Error("authenticated under Standard:", err)
	}
	_, err = cms.VerifyAuthenticated(nil, bytes.NewReader(sealed), key, &cms.DecryptOptions{AllowUnauthenticated: true, Policy: policy.Strict()})
	if !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error("authenticated under Strict:", err)
	}

	// The mode cannot be turned on after the program has started.
	child := exec.Command(os.Args[0], "-test.run=^TestPolicyDecidesPKCS1v15$")
	child.Env = append(os.Environ(), "CMS_FIPS_CHILD=1", "GODEBUG=fips140=on")
	if out, err := child.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}

func refusesPKCS1v15(t *testing.T, name string, p *policy.Policy) {
	t.Helper()
	key := []cms.RecipientKey{recipientKey(t, "rsa")}
	for _, msg := range []string{"rsa-v15-aes-256-cbc", "rsa-v15-aes-256-gcm"} {
		plain, _, err := cms.DecryptBytes(read(t, "encrypted/"+msg+".der"), key, &cms.DecryptOptions{AllowUnauthenticated: true, Policy: p})
		var refused *policy.Error
		if !errors.Is(err, onecrypto.ErrPolicy) || !errors.As(err, &refused) || plain != nil {
			t.Error(name, msg, err)
			continue
		}
		// Strict and CNSA2 refuse CBC content before they look at the recipient.
		if (p.FIPS || msg == "rsa-v15-aes-256-gcm") && refused.Decision.Algorithm != policy.RSAPKCS1v15Encryption {
			t.Error(name, msg, err)
		}
	}
}
