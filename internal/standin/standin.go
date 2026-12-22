// Package standin makes the bytes that take the place of a session key when a
// key held elsewhere could not decrypt one, so that bad padding looks like a
// wrong key.
package standin

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
)

// Key returns n bytes that depend only on secret, the public key and the
// ciphertext: the same message gets the same answer every time, and nobody
// without the secret can tell it from a key that was encrypted.
func Key(secret []byte, pub *rsa.PublicKey, ciphertext []byte, n int) ([]byte, error) {
	mac := hmac.New(sha256.New, secret)
	modulus := pub.N.Bytes()
	mac.Write(binary.BigEndian.AppendUint32(nil, uint32(len(modulus))))
	mac.Write(modulus)
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(pub.E)))
	mac.Write(ciphertext)
	return hkdf.Expand(sha256.New, mac.Sum(nil), "remote key PKCS #1 v1.5 stand-in", n)
}
