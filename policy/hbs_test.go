package policy_test

import (
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/slhdsa"
	"recursiveai.org/go/onecrypto/xmss"
)

func TestHashBasedKeys(t *testing.T) {
	keys := []any{lms.PublicKey{}, lms.HSSPublicKey{}, xmss.PublicKey{}, xmss.MTPublicKey{}}
	for set := slhdsa.SHA2_128s; set <= slhdsa.SHAKE_256f; set++ {
		key, err := slhdsa.NewPublicKey(set, make([]byte, set.PublicKeySize()))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	for _, key := range keys {
		alg := policy.KeyAlgorithm(key)
		if d := policy.Standard().CheckKey(key, policy.UseVerify, time.Time{}); d.Verdict != policy.Accepted {
			t.Errorf("%T %q: %v", key, alg, d.Err())
		}
		if d := policy.CNSA2().CheckKey(key, policy.UseSign, time.Time{}); d.Verdict != policy.Rejected {
			t.Errorf("CNSA2 signs with %q", alg)
		}
	}
}
