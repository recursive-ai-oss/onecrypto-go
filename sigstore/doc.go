// Package sigstore reads Sigstore bundles and trusted roots and verifies a
// bundle offline: the artifact signature, the signing certificate and its
// certificate transparency timestamp, the signer's identity, the time of
// signing and the transparency log entry. The formats are those of
// sigstore/protobuf-specs, and verification follows the Sigstore client
// specification.
//
// Nothing is fetched. The caller supplies the trusted root and is responsible
// for obtaining it securely and keeping it current, for example through TUF,
// which this package does not implement. Neither does it sign.
//
// The signing time comes only from the bundle's signed evidence: the signed
// entry timestamp of a transparency log, or an RFC 3161 time-stamp over the
// signature. The clock of the verifying machine plays no part, so a signature
// made with a short-lived certificate stays verifiable. Certificate revocation
// is not part of Sigstore and is not checked; withdraw trust by changing the
// validity periods of the trusted root.
//
// This library has not had an independent security audit.
package sigstore
