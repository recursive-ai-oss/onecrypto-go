// Package rsapss checks RSASSA-PSS signatures with any pair of hashes and any
// salt length. It handles public values only.
package rsapss

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"encoding/binary"
	"math/big"
)

// maxModulusBits bounds the work of one verification.
const maxModulusBits = 16384

// Verify reports whether signature is a good RSASSA-PSS signature of digest
// with a salt of exactly salt octets. crypto/rsa takes one hash for the message
// and the mask and reads a salt length of zero as "any", so the other cases are
// checked here.
func Verify(pub *rsa.PublicKey, hash, mgf crypto.Hash, salt int, digest, signature []byte) bool {
	if pub == nil || pub.N == nil || !hash.Available() || !mgf.Available() {
		return false
	}
	bits := pub.N.BitLen()
	if bits > maxModulusBits || len(digest) != hash.Size() || salt < 0 {
		return false
	}
	if mgf == hash && salt > 0 {
		return rsa.VerifyPSS(pub, hash, digest, signature, &rsa.PSSOptions{SaltLength: salt, Hash: hash}) == nil
	}
	// RFC 8017 8.1.2 with EMSA-PSS-VERIFY (9.1.2). The minimum modulus is the
	// one crypto/rsa applies.
	if bits < 1024 || pub.N.Sign() <= 0 || pub.N.Bit(0) == 0 || pub.E < 3 || pub.E&1 == 0 {
		return false
	}
	hLen := hash.Size()
	if len(signature) != (bits+7)/8 {
		return false
	}
	s := new(big.Int).SetBytes(signature)
	if s.Cmp(pub.N) >= 0 {
		return false
	}
	m := s.Exp(s, big.NewInt(int64(pub.E)), pub.N)
	emBits := bits - 1
	emLen := (emBits + 7) / 8
	if m.BitLen() > 8*emLen || salt > emLen-hLen-2 {
		return false
	}
	em := m.FillBytes(make([]byte, emLen))
	if em[emLen-1] != 0xbc {
		return false
	}
	db, h := em[:emLen-hLen-1], em[emLen-hLen-1:emLen-1]
	top := byte(0xff) >> (8*emLen - emBits)
	if db[0]&^top != 0 {
		return false
	}
	// MGF1 (RFC 8017 B.2.1).
	w := mgf.New()
	var counter [4]byte
	for i, done := uint32(0), 0; done < len(db); i++ {
		w.Reset()
		w.Write(h)
		binary.BigEndian.PutUint32(counter[:], i)
		w.Write(counter[:])
		for _, b := range w.Sum(nil) {
			if done == len(db) {
				break
			}
			db[done] ^= b
			done++
		}
	}
	db[0] &= top
	zeros := len(db) - salt - 1
	for _, b := range db[:zeros] {
		if b != 0 {
			return false
		}
	}
	if db[zeros] != 1 {
		return false
	}
	check := hash.New()
	check.Write(make([]byte, 8))
	check.Write(digest)
	check.Write(db[zeros+1:])
	return bytes.Equal(check.Sum(nil), h)
}
