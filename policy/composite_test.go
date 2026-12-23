package policy_test

import (
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/policy"
)

func TestCompositeKeys(t *testing.T) {
	sign, err := composite.GenerateKey(composite.MLDSA44_ECDSA_P256_SHA256)
	if err != nil {
		t.Fatal(err)
	}
	kem, err := composite.GenerateDecapsulationKey(composite.MLKEM768_X25519_SHA3_256)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		use policy.Use
		d   policy.Decision
	}{
		{policy.UseSign, policy.Standard().CheckKey(sign.Public(), policy.UseSign, time.Time{})},
		{policy.UseEncrypt, policy.Standard().CheckKey(kem.Public(), policy.UseEncrypt, time.Time{})},
	} {
		if c.d.Verdict != policy.Accepted {
			t.Error(c.d)
		}
	}
	// CNSA 2.0 does not list composites for new data.
	if d := policy.CNSA2().CheckKey(sign.Public(), policy.UseSign, time.Time{}); d.Verdict != policy.Rejected {
		t.Error(d)
	}
}
