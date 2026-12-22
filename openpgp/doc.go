// Package openpgp reads and writes OpenPGP keys and messages (RFC 9580,
// with version 3 and LibrePGP version 5 as read).
//
// Certificates (transferable keys) can be read, judged at a given time and
// used to verify inline, detached and cleartext signatures made with RSA, DSA,
// ECDSA on the NIST and Brainpool curves, Ed25519 and Ed448. Decryption, encryption, signing and
// key generation and editing are declared here and return errors matching
// onecrypto.ErrUnsupported until they are implemented.
//
// # Trust
//
// Which certificates to trust is the caller's decision: a signature is valid
// when it was made by a usable key of one of the certificates given, and the
// result names which. There is no web of trust.
//
// # Input and output
//
// Input may be binary or ASCII armored. Functions that write take the
// destination first. Encrypted or inline signed data is streamed: what is
// written before the function returns is not yet checked, and must be thrown
// away if it returns an error. The functions ending in Bytes return no data
// with an error.
//
// This library has not had an independent security audit.
package openpgp
