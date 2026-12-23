package sshkey_test

import (
	"bytes"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/sshkey"
)

func TestPublicKeyOffTheCurve(t *testing.T) {
	pub, _ := sshkey.ParseAuthorizedKey(read(t, "ecdsa.pub"))
	off := bytes.Clone(pub.Blob)
	off[len(off)-1] ^= 1
	if _, err := sshkey.ParsePublicKey(off); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error(err)
	}
}
