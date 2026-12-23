package policy_test

import (
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/policy"
)

func TestPostQuantumKeys(t *testing.T) {
	for _, p := range []*mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		sk, err := mldsa.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := policy.KeyAlgorithm(sk.Public()); string(got) != p.String() {
			t.Errorf("%s is named %q", p, got)
		}
		if v := policy.Standard().CheckKey(sk.Public(), policy.UseSign, time.Time{}).Verdict; v != policy.Accepted {
			t.Errorf("%s: %v", p, v)
		}
	}
	for _, p := range []*mlkem.Parameters{mlkem.MLKEM512(), mlkem.MLKEM768(), mlkem.MLKEM1024()} {
		dk, err := mlkem.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := policy.KeyAlgorithm(dk.Public()); string(got) != p.String() {
			t.Errorf("%s is named %q", p, got)
		}
	}
	small, err := mlkem.GenerateKey(mlkem.MLKEM512())
	if err != nil {
		t.Fatal(err)
	}
	if v := policy.CNSA2().CheckKey(small.Public(), policy.UseEncrypt, time.Time{}).Verdict; v != policy.Rejected {
		t.Errorf("CNSA 2.0 accepts ML-KEM-512: %v", v)
	}
}
