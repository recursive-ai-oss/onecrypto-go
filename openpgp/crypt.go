package openpgp

import (
	"bytes"
	"io"
)

// Encrypt writes src to dst, encrypted to the recipients in to and to the
// passwords of opts.
func Encrypt(dst io.Writer, src io.Reader, to Keyring, opts *EncryptOptions) error {
	return notImplemented("encryption")
}

// EncryptBytes is Encrypt for data in memory.
func EncryptBytes(data []byte, to Keyring, opts *EncryptOptions) ([]byte, error) {
	var b bytes.Buffer
	if err := Encrypt(&b, bytes.NewReader(data), to, opts); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Decrypt writes the content of an encrypted message to dst. keys holds the
// caller's secret certificates, and may be nil when opts gives another way in.
//
// The content is streamed: integrity is known only at the end. When Decrypt
// returns an error, what was written to dst must be thrown away.
func Decrypt(dst io.Writer, msg io.Reader, keys Keyring, opts *DecryptOptions) (*DecryptResult, error) {
	return nil, notImplemented("decryption")
}

// DecryptBytes is Decrypt for data in memory. It returns no content with an
// error.
func DecryptBytes(msg []byte, keys Keyring, opts *DecryptOptions) ([]byte, *DecryptResult, error) {
	var b bytes.Buffer
	r, err := Decrypt(&b, bytes.NewReader(msg), keys, opts)
	if err != nil {
		return nil, r, err
	}
	return b.Bytes(), r, nil
}

// DecryptSessionKey recovers the session key of a message without decrypting
// its content, which therefore is not checked.
func DecryptSessionKey(msg io.Reader, keys Keyring, opts *DecryptOptions) (*SessionKey, error) {
	return nil, notImplemented("decryption")
}
