package policy_test

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/policy"
)

func TestRules(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	later := time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)
	key := func(bits int) *rsa.PublicKey {
		return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), E: 65537}
	}
	std, strict, cnsa := policy.Standard(), policy.Strict(), policy.CNSA2()
	var zero policy.Policy
	withMD5 := policy.Standard()
	withMD5.AllowExistingMD5()
	for i, c := range []struct {
		got  policy.Decision
		want policy.Verdict
	}{
		{std.Check(policy.SHA1, policy.UseSign, now), policy.Rejected},
		{std.Check(policy.SHA1, policy.UseVerify, now), policy.Flagged},
		{std.Check(policy.SHA1, policy.UseVerify, later), policy.Rejected},
		{std.Check(policy.MD5, policy.UseVerify, now), policy.Rejected},
		{withMD5.Check(policy.MD5, policy.UseVerify, now), policy.Flagged},
		{withMD5.Check(policy.MD5, policy.UseSign, now), policy.Rejected},
		{std.Check(policy.SHA256, policy.UseSign, now), policy.Accepted},
		{std.Check(policy.TripleDESCBC, policy.UseEncrypt, now), policy.Rejected},
		{std.Check(policy.TripleDESCBC, policy.UseDecrypt, now), policy.Flagged},
		{std.Check("nonsense", policy.UseVerify, now), policy.Rejected},
		{std.Check(policy.SHA256, 0, now), policy.Rejected},
		{(*policy.Policy)(nil).Check(policy.SHA256, policy.UseVerify, now), policy.Accepted},
		{zero.Check(policy.SHA256, policy.UseVerify, now), policy.Rejected},
		{std.CheckKey(key(1024), policy.UseSign, now), policy.Rejected},
		{std.CheckKey(key(1024), policy.UseVerify, now), policy.Flagged},
		{std.CheckKey(key(1023), policy.UseVerify, now), policy.Rejected},
		{std.CheckKey(key(2048), policy.UseSign, now), policy.Accepted},
		{std.CheckKey(key(16385), policy.UseVerify, now), policy.Rejected},
		{std.CheckKey("not a key", policy.UseVerify, now), policy.Rejected},
		{strict.Check(policy.SHA1, policy.UseVerify, now), policy.Rejected},
		{strict.Check(policy.AES256CBC, policy.UseDecrypt, now), policy.Rejected},
		{strict.CheckKey(key(2048), policy.UseSign, now), policy.Rejected},
		{cnsa.Check(policy.SHA256, policy.UseSign, now), policy.Rejected},
		{cnsa.Check(policy.SHA256, policy.UseVerify, now), policy.Flagged},
		{cnsa.Check(policy.SHA384, policy.UseSign, now), policy.Accepted},
		{cnsa.Check(policy.SHA1, policy.UseVerify, now), policy.Rejected},
		{cnsa.CheckKey(key(3072), policy.UseSign, now), policy.Rejected},
	} {
		if c.got.Verdict != c.want {
			t.Errorf("case %d %s: %v, want %v", i, c.got.Algorithm, c.got.Verdict, c.want)
		}
		if err := c.got.Err(); (c.want == policy.Rejected) != errors.Is(err, onecrypto.ErrPolicy) {
			t.Errorf("case %d: error %v", i, err)
		}
	}
	changed := std.Clone()
	delete(changed.Rules, policy.SHA256)
	if std.Check(policy.SHA256, policy.UseSign, now).Verdict != policy.Accepted {
		t.Error("Clone shares its rules")
	}
}

func ExamplePolicy_AllowExistingMD5() {
	p := policy.Standard()
	fmt.Println(p.Check(policy.MD5, policy.UseVerify, time.Time{}).Verdict)
	p.AllowExistingMD5()
	fmt.Println(p.Check(policy.MD5, policy.UseVerify, time.Time{}).Verdict)
	// Output:
	// rejected
	// flagged
}

func ExamplePolicy_Check() {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	p := policy.Standard()
	fmt.Println(p.Check(policy.SHA1, policy.UseVerify, at).Verdict)
	fmt.Println(p.Check(policy.SHA1, policy.UseSign, at).Err())
	// Output:
	// flagged
	// policy: SHA-1 rejected: SHA-1 collisions are practical
}
