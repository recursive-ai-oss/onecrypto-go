package cms

import (
	"io"

	"recursiveai.org/go/onecrypto/policy"
)

// Compress writes content as a CompressedData (RFC 3274, zlib) to w.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported
// without writing.
func Compress(w io.Writer, content io.Reader) error { return notImplemented("compression") }

// Decompress reads a CompressedData from msg and writes its content to w,
// producing at most the MaxDecompressedSize of the policy (nil means
// policy.Standard). Compression gives no integrity: discard the output on
// error.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported
// without writing.
func Decompress(w io.Writer, msg io.Reader, p *policy.Policy) error {
	return notImplemented("decompression")
}

// EncryptData writes content as an EncryptedData (RFC 5652 8) under a key both
// sides already hold.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported
// without writing.
func EncryptData(w io.Writer, content io.Reader, key []byte, opts *EncryptOptions) error {
	return notImplemented("EncryptedData")
}

// DecryptData reads an EncryptedData. As with [Decrypt], what has been written
// to w is unverified until it returns, and CBC content is never authenticated.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported
// without writing.
func DecryptData(w io.Writer, msg io.Reader, key []byte, opts *DecryptOptions) (*DecryptResult, error) {
	return nil, notImplemented("EncryptedData")
}

// Digest writes content as a DigestedData (RFC 5652 7), which detects
// accidental damage only.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported
// without writing.
func Digest(w io.Writer, content io.Reader) error { return notImplemented("DigestedData") }

// VerifyDigest reads a DigestedData, writes its content to w and checks the
// digest.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported
// without writing.
func VerifyDigest(w io.Writer, msg io.Reader) error { return notImplemented("DigestedData") }

// Authenticate writes content as an AuthenticatedData (RFC 5652 9): readable
// by anyone, with a MAC the recipients can check.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported
// without writing.
func Authenticate(w io.Writer, content io.Reader, to []Recipient, opts *EncryptOptions) error {
	return notImplemented("AuthenticatedData")
}

// VerifyAuthenticated reads an AuthenticatedData, writes its content to w and
// checks the MAC. What has been written is unverified until it returns nil.
//
// Not implemented yet: returns an error matching onecrypto.ErrUnsupported
// without writing.
func VerifyAuthenticated(w io.Writer, msg io.Reader, keys []RecipientKey, opts *DecryptOptions) error {
	return notImplemented("AuthenticatedData")
}
