package enroll

import (
	"encoding/asn1"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
)

func TestCheckAlgorithm(t *testing.T) {
	alg := func(parameters []byte, oid ...int) pkix.AlgorithmIdentifier {
		return pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier(oid), Parameters: parameters}
	}
	sha1RSA := alg(nil, 1, 2, 840, 113549, 1, 1, 5)
	if err := CheckAlgorithm(sha1RSA, false); !errors.Is(err, errs.ErrPolicy) {
		t.Error(err)
	}
	if err := CheckAlgorithm(sha1RSA, true); err != nil {
		t.Error(err)
	}
	if err := CheckAlgorithm(alg(nil, 1, 2, 840, 113549, 1, 1, 4), true); !errors.Is(err, errs.ErrPolicy) {
		t.Error("MD5:", err)
	}
	// RSASSA-PSS without a hash means SHA-1.
	for _, p := range [][]byte{nil, {0x30, 0}} {
		if err := CheckAlgorithm(alg(p, 1, 2, 840, 113549, 1, 1, 10), false); !errors.Is(err, errs.ErrPolicy) {
			t.Error("PSS:", err)
		}
	}
	pss256 := []byte{0x30, 0x0f, 0xa0, 0x0d, 0x30, 0x0b, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1}
	if err := CheckAlgorithm(alg(pss256, 1, 2, 840, 113549, 1, 1, 10), false); err != nil {
		t.Error(err)
	}
}
