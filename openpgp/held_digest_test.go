package openpgp

import (
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
)

func TestWeakDigests(t *testing.T) {
	o := options(t, "gpg-rsa3072.pub.asc")
	r, err := detached(read(t, "held/gpg-rsa3072-sha1.binary.sig"), read(t, "binary"), o)
	if !errors.Is(err, onecrypto.ErrPolicy) || r.Signatures[0].Status != StatusRejected {
		t.Error(err)
	}
}
