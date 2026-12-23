package argon2

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// The hash was computed with OpenSSL 3.5.10 (openssl kdf ARGON2I): argon2i,
// version 19, m=65536, t=2, p=1, password "password", salt "somesalt".
const referencePHC = "$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$wWKIMhR9lyDFvRz9YTZweHKfbftvj+qf+YFY4NeBbtA"

func TestPHC(t *testing.T) {
	if err := Verify(referencePHC, []byte("password")); err != nil {
		t.Fatal(err)
	}
	if err := Verify(referencePHC, []byte("passwore")); !errors.Is(err, ErrMismatch) || !errors.Is(err, errs.ErrPassphrase) {
		t.Fatal(err)
	}
	h, err := ParsePHC(referencePHC)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := h.Encode(); err != nil || s != referencePHC {
		t.Fatal(s, err)
	}
	if err := (Limits{MaxMemory: 1024}).VerifyPHC(h, []byte("password")); !errors.Is(err, errs.ErrLimit) {
		t.Fatal(err)
	}
	for i := range len(referencePHC) {
		// A truncation at any point is refused or does not verify.
		if err := Verify(referencePHC[:i], []byte("password")); err == nil {
			t.Fatal("accepted a truncation at", i)
		}
	}
	for name, c := range map[string]struct {
		old, new string
		reason   PHCReason
	}{
		"algorithm": {"argon2i", "argon2x", PHCAlgorithm},
		"version":   {"v=19", "v=16", PHCVersion},
		"order":     {"m=65536,t=2", "t=2,m=65536", PHCParameter},
		"zero":      {"t=2", "t=0", PHCParameter},
		"leading":   {"t=2", "t=02", PHCParameter},
		"keyid":     {"p=1", "p=1,keyid=AAAA", PHCUnsupported},
		"padding":   {"c29tZXNhbHQ", "c29tZXNhbHQ=", PHCEncoding},
		"line end":  {"c29tZXNhbHQ", "c29tZXNh\nbHQ", PHCEncoding},
		"extra":     {"$wWK", "$$wWK", PHCMalformed},
	} {
		_, err := ParsePHC(strings.Replace(referencePHC, c.old, c.new, 1))
		var pe *PHCError
		if !errors.As(err, &pe) || pe.Reason != c.reason {
			t.Error(name, err)
		}
	}
	if _, err := ParsePHC(referencePHC + strings.Repeat("A", maxPHCLen)); !errors.Is(err, errs.ErrFormat) {
		t.Error(err)
	}
}

func FuzzParsePHC(f *testing.F) {
	f.Add(referencePHC)
	f.Fuzz(func(t *testing.T, s string) {
		h, err := ParsePHC(s)
		if err != nil {
			return
		}
		if out, err := h.Encode(); err != nil || out != s {
			t.Fatal("does not encode back", err)
		}
	})
}

func ExampleHashPassword() {
	// A deliberately small cost, so that the example runs quickly.
	stored, err := HashPassword([]byte("correct horse"), Params{Passes: 1, Memory: 64, Lanes: 1}, nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(Verify(stored, []byte("correct horse")))
	fmt.Println(Verify(stored, []byte("battery staple")))
	// Output:
	// <nil>
	// argon2: password does not match the hash
}

func ExampleVerify() {
	fmt.Println(Verify("$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$wWKIMhR9lyDFvRz9YTZweHKfbftvj+qf+YFY4NeBbtA", []byte("password")))
	// Output: <nil>
}

func ExampleParsePHC() {
	h, err := ParsePHC(referencePHC)
	fmt.Println(h.Params.Mode, h.Params.Memory, h.Params.Passes, h.Params.Lanes, err)
	// Output: argon2i 65536 2 1 <nil>
}

func TestHashOptions(t *testing.T) {
	l := Limits{}
	stored, err := l.HashPassword([]byte("p"), Params{Passes: 1, Memory: 64, Lanes: 1}, &HashOptions{SaltLength: 24, HashLength: 48})
	if err != nil {
		t.Fatal(err)
	}
	h, err := ParsePHC(stored)
	if err != nil || len(h.Salt) != 24 || len(h.Hash) != 48 {
		t.Fatal(stored, err)
	}
	if err := l.Verify(stored, []byte("p")); err != nil {
		t.Fatal(err)
	}
}
