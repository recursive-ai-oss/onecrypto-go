package legacy

import "crypto/cipher"

// FromBlock presents a block cipher of the standard library, or any other
// [crypto/cipher.Block], as a [Cipher], so that the modes of this package can
// read old data under AES, Camellia or Triple DES.
func FromBlock(b cipher.Block) Cipher { return forward{b} }

type forward struct{ cipher.Block }

func (f forward) encrypt(dst, src []byte) { f.Encrypt(dst, src) }

// NewOpenPGPCFBDecrypter returns a stream that decrypts the body of an OpenPGP
// Symmetrically Encrypted Data packet (RFC 9580 5.7), which uses CFB with a
// resynchronization: the IV is all zeros, and after the first BlockSize+2 bytes
// the shift register is reloaded with the ciphertext bytes from the third to
// the last of those.
//
// The output starts with the BlockSize+2 bytes of the random prefix, which the
// caller removes. The last two of them repeat the two before; do not report a
// mismatch apart from other failures, since that answers questions about the
// key (RFC 9580 13.4).
//
// This packet has no integrity protection at all: anyone can alter what it
// decrypts to. Integrity protected OpenPGP data (version 1 SEIPD) uses plain
// CFB with a zero IV instead, which [NewCFBDecrypter] does.
//
// The stream takes ciphertext in pieces of any length. XORKeyStream panics if
// dst is shorter than src; the two must overlap entirely or not at all.
func NewOpenPGPCFBDecrypter(c Cipher) cipher.Stream {
	n := c.BlockSize()
	// The IV has the length the cipher asks for, so this cannot fail.
	s, err := newCFB(c, make([]byte, n))
	if err != nil {
		panic(err)
	}
	return &resync{cfb: s, head: make([]byte, 0, n+2)}
}

type resync struct {
	cfb  *cfb
	head []byte // the ciphertext of the prefix; full once resynchronized
}

func (s *resync) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("legacy: output smaller than input")
	}
	if missing := cap(s.head) - len(s.head); missing > 0 {
		n := min(missing, len(src))
		s.head = append(s.head, src[:n]...)
		s.cfb.XORKeyStream(dst, src[:n])
		dst, src = dst[n:], src[n:]
		if len(s.head) < cap(s.head) {
			return
		}
		copy(s.cfb.reg, s.head[2:])
		s.cfb.used = 0
	}
	s.cfb.XORKeyStream(dst, src)
}
