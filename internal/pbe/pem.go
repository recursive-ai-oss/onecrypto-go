package pbe

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"encoding/hex"
	"strings"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

// DecryptPEM decrypts the body of a PEM block that carries the DEK-Info header
// of OpenSSL's older private key files. The key is EVP_BytesToKey over MD5
// with one iteration and the first eight octets of the IV as the salt. plain
// works as for [Decrypt].
func DecryptPEM(m *Meter, dekInfo string, body, password []byte, plain func([]byte) bool) ([]byte, error) {
	name, ivHex, ok := strings.Cut(dekInfo, ",")
	if !ok {
		return nil, malformed()
	}
	var keyLen, blockSize int
	switch name {
	case "AES-128-CBC":
		keyLen, blockSize = 16, aes.BlockSize
	case "AES-192-CBC":
		keyLen, blockSize = 24, aes.BlockSize
	case "AES-256-CBC":
		keyLen, blockSize = 32, aes.BlockSize
	case "DES-EDE3-CBC":
		keyLen, blockSize = 24, des.BlockSize
	default:
		return nil, unsupported("PEM cipher")
	}
	iv, err := hex.DecodeString(ivHex)
	if err != nil || len(iv) != blockSize {
		return nil, malformed()
	}
	m.Flag(policy.MD5)
	if name == "DES-EDE3-CBC" {
		m.Flag(policy.TripleDESCBC)
	}
	var key, d []byte
	for len(key) < keyLen {
		h := md5.New()
		h.Write(d)
		h.Write(password)
		h.Write(iv[:8])
		d = h.Sum(nil)
		key = append(key, d...)
	}
	defer clear(key)
	var block cipher.Block
	if name == "DES-EDE3-CBC" {
		block, err = des.NewTripleDESCipher(key[:keyLen])
	} else {
		block, err = aes.NewCipher(key[:keyLen])
	}
	if err != nil {
		return nil, errs.Wrap(errs.ErrPolicy, "onecrypto: cipher not available", err)
	}
	return decryptCBC(cipher.NewCBCDecrypter(block, iv), body, plain)
}
