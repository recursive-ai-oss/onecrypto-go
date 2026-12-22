package openpgp

import (
	"bytes"
	"io"

	"recursiveai.org/go/onecrypto/openpgp/packet"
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
// The content is streamed to dst as it is decrypted, before its integrity is
// known: when Decrypt returns an error, what was written must be thrown away.
// Version 2 and OCB data is written a chunk at a time, each chunk checked, but
// only the end shows that none is missing.
//
// A wrong key, a damaged session key and altered or truncated data are not told
// apart: the error matches both onecrypto.ErrWrongKey and
// onecrypto.ErrTampered. A locked key without its passphrase gives an error
// matching onecrypto.ErrPassphrase.
//
// The result is returned with the error when the message decrypted and only
// the signatures asked for by DecryptOptions.Verify failed.
func Decrypt(dst io.Writer, msg io.Reader, keys Keyring, opts *DecryptOptions) (*DecryptResult, error) {
	return newDecryption(keys, opts).run(dst, msg)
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
// its content, which therefore is not checked. So that the answer tells an
// attacker nothing, a session key packet that does not open with its recipient's
// key yields a stand-in session key and no error: the same one every time for
// the same key and packet.
//
// A DecryptionKey's Decrypter must likewise not answer a badly padded value with
// bytes that change from call to call; returning an error is enough.
func DecryptSessionKey(msg io.Reader, keys Keyring, opts *DecryptOptions) (*SessionKey, error) {
	d := newDecryption(keys, opts)
	in, err := binaryInput(msg)
	if err != nil {
		return nil, err
	}
	p, err := d.sessionPackets(packet.NewReader(in))
	if err != nil {
		return nil, err
	}
	h, err := readDataHeader(p.data.Tag, p.dataInput)
	if err != nil {
		return nil, err
	}
	list, err := d.sessionKeys(p, h)
	if err != nil {
		return nil, err
	}
	c, _ := selectKey(h, list, p.dataInput)
	return &SessionKey{Cipher: c.cipher, Key: c.key}, nil
}
