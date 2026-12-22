// Package msgsign signs with keys that take the whole message and hash it
// themselves, such as an RSA or ECDSA key in an ssh-agent, which cannot sign a
// digest.
package msgsign

import (
	"bytes"
	"crypto"
	"io"
)

// messageSigner has the method of crypto.MessageSigner (Go 1.25).
type messageSigner interface {
	SignMessage(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error)
}

// Whole reports whether key can be given a whole message to hash and sign.
func Whole(key crypto.Signer) bool {
	_, ok := key.(messageSigner)
	return ok
}

// Sign asks key for a signature. input is what crypto.Signer.Sign takes: the
// digest of message, or the message itself when opts has no hash. A key with a
// SignMessage method is given message instead of the digest, unless message is
// nil because it is not at hand.
//
// The key gets copies, and nothing it returns is checked here: the caller must
// verify the signature under the public key before releasing it.
func Sign(key crypto.Signer, random io.Reader, message, input []byte, opts crypto.SignerOpts) ([]byte, error) {
	if m, ok := key.(messageSigner); ok && message != nil && opts.HashFunc() != 0 {
		return m.SignMessage(random, bytes.Clone(message), opts)
	}
	return key.Sign(random, bytes.Clone(input), opts)
}
