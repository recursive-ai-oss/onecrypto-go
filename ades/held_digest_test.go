package ades_test

import (
	"crypto"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
)

func TestASiCManifestRefusesSHA1(t *testing.T) {
	if _, err := ades.NewASiCManifest("META-INF/s.p7s", "", twoFiles, crypto.SHA1, ""); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Error("SHA-1:", err)
	}
}
