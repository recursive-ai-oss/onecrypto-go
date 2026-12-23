package ades_test

import (
	"crypto/x509"
	"testing"

	"recursiveai.org/go/onecrypto/ades"
)

// A certificate that may not sign fails the chain constraints.
func TestKeyAgreementSigner(t *testing.T) {
	checkOtherFaults(t, map[string]otherFault{
		"unfit and good": {x509.KeyUsageKeyAgreement, false, false, ades.ChainConstraintsFailure, false, false},
	})
}
