package sshsig_test

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sshkey"
	"recursiveai.org/go/onecrypto/sshsig"
)

// The policy is judged at the reference time, not at the present.
func TestPolicyAtReferenceTime(t *testing.T) {
	_, user, _ := ed25519.GenerateKey(nil)
	key, _ := sshkey.NewPublicKey(user.Public())
	sig, err := sshsig.Sign(strings.NewReader("m"), user, "file", nil)
	if err != nil {
		t.Fatal(err)
	}
	signers, err := sshsig.ParseAllowedSigners(append([]byte("alice "), key.MarshalAuthorizedKey()...))
	if err != nil {
		t.Fatal(err)
	}
	p := policy.Standard()
	rule := p.Rules[policy.Ed25519]
	rule.ExistingRejectedFrom = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	p.Rules[policy.Ed25519] = rule
	verify := func(year int) error {
		_, err := sshsig.Verify(sig, strings.NewReader("m"), "file", "alice", signers,
			&sshsig.VerifyOptions{Policy: p, Time: time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC)})
		return err
	}
	if err := verify(2024); err != nil {
		t.Error(err)
	}
	if verify(2026) == nil {
		t.Error("accepted after the policy stopped allowing it")
	}
}

