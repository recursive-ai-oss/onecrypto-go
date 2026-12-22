// Package onecrypto is a pure-Go cryptography (not cryptocurrency) library for
// the formats that messages, documents and keys use. This package holds what
// every package shares, the error categories and the key interfaces, and [Load],
// which reads a key or certificate file of any kind.
//
// # Keys
//
// Private keys are interfaces, so that a key can live in memory, in a hardware
// token, in an operating system key store or in a remote service:
//
//   - to sign, a [crypto.Signer];
//   - to decrypt with RSA, a [crypto.Decrypter];
//   - to agree on a key with ECDH, or to decapsulate with a KEM, a [KeyAgreer].
//
// An implementation that needs a context, a PIN or a session takes it when it
// is constructed.
//
// # Errors
//
// Errors caused by the data, the keys, the policy or a limit match one of the
// Err values of this package with errors.Is, whichever package returned them;
// errors.As gives the detail. Errors from the caller's readers and writers are
// passed through.
//
// This library has not had an independent security audit.
package onecrypto
