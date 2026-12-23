package openpgp_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/policy"
)

// CNSA 2.0 takes one of the key types, which the error names.
func TestGenerateCNSA2(t *testing.T) {
	o := openpgp.GenerateOptions{UserIDs: []string{"alice"}, Policy: policy.CNSA2()}
	for _, kind := range []openpgp.KeyType{openpgp.Curve25519, openpgp.MLDSA65Ed25519} {
		o.Type = kind
		_, err := openpgp.Generate(&o)
		if !errors.Is(err, onecrypto.ErrPolicy) || !strings.Contains(err.Error(), "MLDSA87Ed448") {
			t.Error(kind, err)
		}
	}
	o.Type = openpgp.MLDSA87Ed448
	c, err := openpgp.Generate(&o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SigningKey(time.Now(), o.Policy); err != nil {
		t.Error(err)
	}
}
