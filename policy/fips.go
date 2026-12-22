package policy

import (
	"crypto/fips140"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// FIPSError reports an algorithm that [Policy.FIPS] refuses. It matches
// onecrypto.ErrPolicy, and errors.As finds the *Error inside it.
type FIPSError struct {
	// Algorithm is what was refused. It is empty when only the mode was
	// asked about, by [Policy.CheckFIPS].
	Algorithm Algorithm
	// Inactive means that the program does not run in FIPS 140-3 mode, so
	// that everything is refused.
	Inactive bool

	cause error
}

const inactiveReason = "the policy asks for FIPS mode and the program does not run in FIPS 140-3 mode (start it with GODEBUG=fips140=on)"

const refFIPS = "go.dev/doc/security/fips140"

func (e *FIPSError) Error() string {
	if e.Inactive {
		return "policy: " + inactiveReason
	}
	return "policy: " + string(e.Algorithm) + " rejected: not provided by the Go Cryptographic Module"
}

// Is reports whether target is the policy category.
func (e *FIPSError) Is(target error) bool { return target == errs.ErrPolicy }

// Unwrap returns the *Error of the rejected decision.
func (e *FIPSError) Unwrap() error { return e.cause }

type fipsRefusal uint8

const (
	fipsNotProvided fipsRefusal = iota + 1
	fipsInactive
)

// CheckFIPS returns a *FIPSError when p asks for FIPS mode and the program is
// not running in it, which cannot be changed once it has started. Call it at
// start-up to fail early; decisions reject everything in that state anyway.
//
// With FIPS set, a decision rejects every algorithm that the Go Cryptographic
// Module does not provide, following Go's documentation of the module (version
// 1.0.0 for Go 1.24 to 1.26): accepted are SHA-1 (to read), SHA-2, SHA-3 and
// SHAKE256, RSA, ECDSA and ECDH on the NIST curves, Ed25519, ML-KEM-768 and
// ML-KEM-1024, AES in CBC and GCM, and PBKDF2, each subject to the other
// rules. Everything this module implements itself is refused, among them
// ML-DSA, SLH-DSA, LMS, XMSS, composites, Ed448, Brainpool, ChaCha20, CCM,
// Argon2, scrypt and the legacy ciphers, and so are X25519, MD5 and DSA.
//
// The switch limits what is asked of the policy. It is not a validation or a
// certification of this module, and a package that does not ask the policy
// about an operation is not limited by it.
func (p *Policy) CheckFIPS() error {
	if p == nil || !p.FIPS || fips140.Enabled() {
		return nil
	}
	return &FIPSError{Inactive: true}
}

func fipsProvides(a Algorithm) bool {
	switch a {
	case SHA1, SHA224, SHA256, SHA384, SHA512, SHA3_256, SHA3_384, SHA3_512, SHAKE256,
		RSA, RSAOAEPSHA1, P224, P256, P384, P521, Ed25519, MLKEM768, MLKEM1024,
		AES, AES128CBC, AES192CBC, AES256CBC, AES128GCM, AES192GCM, AES256GCM, PBKDF2:
		return true
	}
	return false
}

func fipsJudge(d Decision) Decision {
	switch {
	case !fips140.Enabled():
		d.fips, d.Reason = fipsInactive, inactiveReason
	case !fipsProvides(d.Algorithm):
		d.fips, d.Reason = fipsNotProvided, "not provided by the Go Cryptographic Module"
	default:
		return d
	}
	d.Verdict, d.Reference = Rejected, refFIPS
	return d
}
