package openpgp

// Every dispatch on a cipher or AEAD identifier is here.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"time"

	"recursiveai.org/go/onecrypto/camellia"
	"recursiveai.org/go/onecrypto/eax"
	"recursiveai.org/go/onecrypto/legacy"
	"recursiveai.org/go/onecrypto/ocb"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// tagSize is the size of the tag of every AEAD mode (RFC 9580 9.6).
const tagSize = 16

func keySize(c packet.CipherAlgorithm) int {
	switch c {
	case packet.IDEA, packet.CAST5, packet.Blowfish, packet.AES128, packet.Camellia128:
		return 16
	case packet.TripleDES, packet.AES192, packet.Camellia192:
		return 24
	case packet.AES256, packet.Twofish, packet.Camellia256:
		return 32
	}
	return 0
}

// modernBlock returns a cipher that new data may use.
func modernBlock(c packet.CipherAlgorithm, key []byte) (cipher.Block, error) {
	if len(key) != keySize(c) {
		return nil, malformed("session key length")
	}
	switch c {
	case packet.AES128, packet.AES192, packet.AES256:
		return aes.NewCipher(key)
	case packet.Camellia128, packet.Camellia192, packet.Camellia256:
		return camellia.NewCipher(key)
	}
	return nil, unsupported("this cipher")
}

func isModern(c packet.CipherAlgorithm) bool {
	return c >= packet.AES128 && c <= packet.AES256 || c >= packet.Camellia128 && c <= packet.Camellia256
}

// legacyBlock returns any cipher, for reading.
func legacyBlock(c packet.CipherAlgorithm, key []byte) (legacy.Cipher, error) {
	if len(key) != keySize(c) || len(key) == 0 {
		return nil, malformed("session key length")
	}
	switch c {
	case packet.IDEA:
		return legacy.NewIDEA(key)
	case packet.TripleDES:
		b, err := des.NewTripleDESCipher(key)
		if err != nil {
			return nil, err
		}
		return legacy.FromBlock(b), nil
	case packet.CAST5:
		return legacy.NewCAST5(key)
	case packet.Blowfish:
		return legacy.NewBlowfish(key)
	case packet.Twofish:
		return legacy.NewTwofish(key)
	}
	b, err := modernBlock(c, key)
	if err != nil {
		return nil, err
	}
	return legacy.FromBlock(b), nil
}

// cfbDecrypter returns CFB decryption with a full block of feedback.
func cfbDecrypter(c packet.CipherAlgorithm, key, iv []byte) (cipher.Stream, error) {
	if isModern(c) {
		b, err := modernBlock(c, key)
		if err != nil {
			return nil, err
		}
		// crypto/cipher runs CFB one block at a time; Camellia has a faster one.
		if own, ok := b.(interface{ NewCFBDecrypter([]byte) cipher.Stream }); ok {
			return own.NewCFBDecrypter(iv), nil
		}
		//lint:ignore SA1019 OpenPGP defines its data in CFB mode
		return cipher.NewCFBDecrypter(b, iv), nil
	}
	b, err := legacyBlock(c, key)
	if err != nil {
		return nil, err
	}
	return legacy.NewCFBDecrypter(b, iv)
}

// newAEAD returns the mode over the cipher (RFC 9580 9.6).
func newAEAD(mode packet.AEADAlgorithm, c packet.CipherAlgorithm, key []byte) (cipher.AEAD, error) {
	if mode.NonceSize() == 0 {
		return nil, unsupported("this AEAD mode")
	}
	b, err := modernBlock(c, key)
	if err != nil {
		return nil, err
	}
	switch mode {
	case packet.EAX:
		return eax.NewWithSizes(b, mode.NonceSize(), tagSize)
	case packet.OCB:
		return ocb.NewWithSizes(b, mode.NonceSize(), tagSize)
	}
	return cipher.NewGCM(b)
}

// cipherAllowed judges a cipher for reading data.
func cipherAllowed(c packet.CipherAlgorithm, p *policy.Policy, now time.Time) error {
	if c.BlockSize() == 8 {
		// The 64-bit block ciphers are judged as Triple DES is.
		return p.Check(policy.TripleDESCBC, policy.UseDecrypt, now).Err()
	}
	return nil
}
