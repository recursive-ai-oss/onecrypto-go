package x448

import (
	"math/rand/v2"
	"testing"
)

// The fixed-base computation has to give the bytes of the ladder on u = 5 for
// every scalar.
func TestScalarBaseMultAgainstLadder(t *testing.T) {
	var scalars [][56]byte
	for _, fill := range []byte{0x00, 0x01, 0x03, 0x77, 0x88, 0x80, 0xff} {
		var k [56]byte
		for i := range k {
			k[i] = fill
		}
		scalars = append(scalars, k)
	}
	// 4L, a multiple of the group order that clamping leaves as it is: the
	// result is zero.
	var zero [56]byte
	for i := range zero {
		zero[i] = 0xff
	}
	copy(zero[:], []byte{
		0xcc, 0x13, 0x61, 0xad, 0x4a, 0x0a, 0xe3, 0x8d, 0x54, 0x3d, 0x16, 0x37, 0xca, 0x09, 0xb3, 0x85,
		0x40, 0xda, 0x58, 0xbb, 0x26, 0x6d, 0x3b, 0x11, 0xa7, 0x8f, 0x28, 0xf3, 0xfd,
	})
	if clamp(&zero) != zero || scalarBaseMult(&zero) != [56]byte{} {
		t.Fatal("4L")
	}
	scalars = append(scalars, zero)
	r := rand.NewChaCha8([32]byte{2})
	for range 40 {
		var k [56]byte
		r.Read(k[:])
		scalars = append(scalars, k)
	}
	base := [56]byte{5}
	for _, k := range scalars {
		if scalarBaseMult(&k) != scalarMult(&k, &base) {
			t.Fatalf("scalar %x", k)
		}
	}
}
