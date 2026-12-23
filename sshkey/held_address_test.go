package sshkey_test

import (
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/sshkey"
)

// ssh-keygen -s refuses patterns and address bits beyond the prefix.
func TestSourceAddressEntries(t *testing.T) {
	for _, e := range []string{"192.0.2.*", "*", "192.0.2.?", "192.0.2.1/24", "2001:db8::1/32", "192.0.2.0/33"} {
		if _, err := sshkey.SourceAddressOption(e); !errors.Is(err, errs.ErrFormat) {
			t.Errorf("%q: %v", e, err)
		}
	}
	if _, err := sshkey.SourceAddressOption("192.0.2.1", "192.0.2.0/24", "2001:db8::/32", "::1"); err != nil {
		t.Error(err)
	}
}
