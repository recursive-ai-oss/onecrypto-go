package onecrypto

import "crypto"

// KeyAgreer is a private key that derives a shared secret from what a sender
// sent: an ECDH key or a KEM decapsulation key. It is the counterpart of
// crypto.Signer and crypto.Decrypter for keys that neither signs nor decrypts
// with, and lets such a key stay in a token, a key store or a service.
type KeyAgreer interface {
	// Public returns the public key.
	Public() crypto.PublicKey
	// SharedSecret returns the raw shared secret for fromSender, without any
	// key derivation. For ECDH, fromSender is the sender's public key, as an
	// uncompressed point (SEC 1 2.3.3) or, for X25519 and X448, the
	// u-coordinate (RFC 7748); the result is the x-coordinate or the
	// u-coordinate of the product. For a KEM, fromSender is the ciphertext.
	//
	// An implementation must reject points that are not on the curve and an
	// all-zero X25519 or X448 result, and must not return an error that
	// depends on the private key when a KEM ciphertext is invalid (implicit
	// rejection). Decryption passes its errors on only when they match
	// ErrKeyUnavailable.
	SharedSecret(fromSender []byte) ([]byte, error)
}
