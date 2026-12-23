package sshkey_test

import (
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/sshkey"
)

// Serial numbers that join into one range are one record.
func TestRevocationListRecordsCountedAsWritten(t *testing.T) {
	alternate := func(l *sshkey.RevocationList, n int) {
		for range n {
			l.RevokeSerials(nil, 9, 9)
			l.RevokeSerials(nil, 1, 1)
		}
	}
	// Over the default limit before joining.
	l := &sshkey.RevocationList{}
	alternate(l, 2_100_000)
	file, err := l.Marshal()
	if err != nil {
		t.Fatal("a list of two serials:", err)
	}

	// A parsed list is held to the limits it was read with.
	l, err = sshkey.ParseRevocationList(file, sshkey.RevocationLimits{MaxRecords: 3})
	if err != nil {
		t.Fatal(err)
	}
	alternate(l, 100)
	if _, err := l.Marshal(); err != nil {
		t.Fatal(err)
	}
	l.RevokeSerials(nil, 20, 20)
	if _, err := l.Marshal(); !errors.Is(err, errs.ErrLimit) {
		t.Fatal("over the limit:", err)
	}
}
