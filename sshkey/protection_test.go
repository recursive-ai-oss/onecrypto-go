package sshkey_test

import (
	"testing"

	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sshkey"
)

func TestProtectionWarnings(t *testing.T) {
	for name, want := range map[string]policy.Algorithm{
		"enc-aes128-cbc": policy.AES128CBC, "enc-aes256-ctr": "", "enc-aes256-gcm": "",
	} {
		k, err := sshkey.ParsePrivateKey(read(t, name), []byte("secret"), policy.Limits{})
		if err != nil {
			t.Fatal(name, err)
		}
		switch {
		case want == "" && len(k.Warnings) != 0:
			t.Errorf("%s: flagged %v", name, k.Warnings)
		case want != "" && (len(k.Warnings) != 1 || k.Warnings[0].Algorithm != want):
			t.Errorf("%s: flagged %v, want %s", name, k.Warnings, want)
		}
	}
}
