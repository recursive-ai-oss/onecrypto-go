// Package openpgp reads and writes OpenPGP keys and messages (RFC 9580,
// with version 3 and LibrePGP version 5 as read).
//
// The post-quantum algorithms of RFC 9980 are read and written; a certificate
// that has a post-quantum encryption key is encrypted to with it. LibrePGP's
// ML-KEM keys, as GnuPG makes them, are read and encrypted to but never made,
// those over the NIST curves excepted. This library's post-quantum code is not
// part of the Go Cryptographic Module.
//
// Certificates (transferable keys) can be read, generated, edited, merged and
// judged at a given time. Messages are signed inline, detached or as
// cleartext, encrypted to certificates and passwords, decrypted and verified.
// New data is written as RFC 9580 defines it; LibrePGP forms only when asked
// for by name, and never SHA-1 signatures, 64-bit block ciphers or data
// without integrity protection. Web Key Directory URLs, lookup responses and
// Autocrypt are handled without fetching anything.
//
// # Trust
//
// Which certificates to trust is the caller's decision: a signature is valid
// when it was made by a usable key of one of the certificates given, and the
// result names which. There is no web of trust.
// A revocation by a designated revoker counts only when that revoker's
// certificate is given; see [Key.State].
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
