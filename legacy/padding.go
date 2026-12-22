package legacy

import (
	"crypto/subtle"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// UnpadPKCS7 removes PKCS #7 padding (RFC 5652 6.3) from the plaintext of a CBC
// decryption and returns the data before it, which shares its memory.
//
// Whether the padding was valid is checked in constant time and reported as
// onecrypto.ErrDecryption. That alone does not prevent a padding oracle: a
// program that tells an attacker whether this failed, or behaves differently in
// any observable way, lets them decrypt data. Verify a MAC or signature over the
// ciphertext first where the format has one.
//
// A plaintext that is empty or not a whole number of blocks, and a block size
// outside 1 to 255, are reported as onecrypto.ErrFormat.
func UnpadPKCS7(plaintext []byte, blockSize int) ([]byte, error) {
	if blockSize < 1 || blockSize > 255 || len(plaintext) == 0 || len(plaintext)%blockSize != 0 {
		return nil, errs.New(errs.ErrFormat, "legacy: padded data is not a whole number of blocks")
	}
	last := plaintext[len(plaintext)-blockSize:]
	n := int(last[blockSize-1])
	good := subtle.ConstantTimeLessOrEq(1, n) & subtle.ConstantTimeLessOrEq(n, blockSize)
	for i := range blockSize {
		// The byte i places from the end is padding if i < n.
		inPadding := subtle.ConstantTimeLessOrEq(i+1, n)
		good &= subtle.ConstantTimeByteEq(last[blockSize-1-i], byte(n)) | (inPadding ^ 1)
	}
	if good != 1 {
		return nil, errs.ErrDecryption
	}
	return plaintext[:len(plaintext)-n], nil
}
