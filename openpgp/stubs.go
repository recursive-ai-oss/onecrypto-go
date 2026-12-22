package openpgp

import "io"

// Verify verifies an inline signed message.
func Verify(dst io.Writer, msg io.Reader, opts *VerifyOptions) (*Result, error) {
	return nil, notImplemented("verification")
}

// VerifyBytes verifies an inline signed message in memory.
func VerifyBytes(msg []byte, opts *VerifyOptions) ([]byte, *Result, error) {
	return nil, nil, notImplemented("verification")
}

// VerifyDetached verifies signatures of content.
func VerifyDetached(signature, content io.Reader, opts *VerifyOptions) (*Result, error) {
	return nil, notImplemented("verification")
}

// VerifyCleartext verifies a cleartext signed message.
func VerifyCleartext(dst io.Writer, msg io.Reader, opts *VerifyOptions) (*Result, error) {
	return nil, notImplemented("verification")
}
