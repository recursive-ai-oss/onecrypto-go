package legacy

import "recursiveai.org/go/onecrypto/internal/blowfish"

// BlowfishBlockSize is the block size of Blowfish in bytes.
const BlowfishBlockSize = blowfish.BlockSize

// Blowfish is a Blowfish key expanded for decryption. It is safe for concurrent
// use.
//
// Blowfish is not constant time: it indexes its S-boxes with bytes derived from
// the key and the data, in the key schedule and in every block, as the
// algorithm defines. Code sharing the processor cache may learn something about
// both. Its 64-bit block also limits how much data one key can protect. Use it
// only to read data that already exists.
type Blowfish struct {
	c *blowfish.Cipher
}

var _ Cipher = (*Blowfish)(nil)

// NewBlowfish expands a key of 4 to 56 bytes (32 to 448 bits, the range
// Schneier's definition gives). Any other length is a [KeySizeError].
func NewBlowfish(key []byte) (*Blowfish, error) {
	if len(key) < 4 || len(key) > 56 {
		return nil, KeySizeError(len(key))
	}
	return &Blowfish{blowfish.New(key)}, nil
}

// BlockSize returns [BlowfishBlockSize].
func (b *Blowfish) BlockSize() int { return BlowfishBlockSize }

// Decrypt implements [Cipher].
func (b *Blowfish) Decrypt(dst, src []byte) { b.c.Decrypt(dst, src) }

func (b *Blowfish) encrypt(dst, src []byte) { b.c.Encrypt(dst, src) }
