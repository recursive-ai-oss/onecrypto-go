package sshkey_test

import (
	"errors"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/sshkey"
)

// ssh-keygen calls attested credential data in an assertion invalid.
func TestWebAuthnAttestedDataFlag(t *testing.T) {
	k := newWebAuthnKey(t)
	_, err := k.pub.VerifySignature([]byte("data"), k.sign(t, []byte("data"), 0x41, ""),
		sshkey.SignatureAlgorithms(), nil, time.Time{})
	if !errors.Is(err, errs.ErrFormat) {
		t.Error("attested data flag:", err)
	}
}
