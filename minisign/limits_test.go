package minisign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"math"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

// The largest MaxContentSize must not turn a legacy message into an empty one.
func TestLegacyLargestLimit(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv := k.Signer.(ed25519.PrivateKey)
	sign := func(message string) []byte {
		sig := ed25519.Sign(priv, []byte(message))
		global := ed25519.Sign(priv, append(bytes.Clone(sig), 't'))
		b := append(append([]byte(algLegacy), k.ID[:]...), sig...)
		enc := base64.StdEncoding
		return []byte(untrustedPrefix + "x\n" + enc.EncodeToString(b) + "\n" + trustedPrefix + "t\n" + enc.EncodeToString(global) + "\n")
	}
	o := &VerifyOptions{AllowLegacy: true, Limits: policy.Limits{MaxContentSize: math.MaxInt64}}
	if _, err := Verify(strings.NewReader("message"), sign("message"), k.Public(), o); err != nil {
		t.Error("honest signature:", err)
	}
	if _, err := Verify(strings.NewReader("message"), sign(""), k.Public(), o); !errors.Is(err, errs.ErrTampered) {
		t.Error("signature of an empty file:", err)
	}
}

// What Sign writes, Verify reads.
func TestLongestComments(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c := strings.Repeat("a", maxComment)
	sig, err := Sign(strings.NewReader("m"), k, &SignOptions{TrustedComment: c, UntrustedComment: c})
	if err != nil {
		t.Fatal(err)
	}
	sig = bytes.ReplaceAll(sig, []byte("\n"), []byte("\r\n"))
	if _, err := Verify(strings.NewReader("m"), sig, k.Public(), nil); err != nil {
		t.Error(err)
	}
}
