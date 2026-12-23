package camellia

import (
	"bytes"
	"crypto/cipher"
	"math/rand/v2"
	"testing"
)

// plain hides every method but those of cipher.Block, so that crypto/cipher runs
// its generic modes, one block at a time: the reference.
type plain struct{ cipher.Block }

func random(r *rand.ChaCha8, n int) []byte {
	b := make([]byte, n)
	r.Read(b)
	return b
}

func TestCrypt8(t *testing.T) {
	r := rand.NewChaCha8([32]byte{1})
	for _, keyLen := range []int{16, 24, 32} {
		for range 50 {
			b, err := NewCipher(random(r, keyLen))
			if err != nil {
				t.Fatal(err)
			}
			c := b.(*block)
			for _, k := range [][]uint64{c.enc[:c.n], c.dec[:c.n]} {
				var keys slicedKeys
				keys.set(k)
				var hi, lo, wantHi, wantLo planes
				for i := range parallel {
					hi[i], lo[i] = r.Uint64(), r.Uint64()
					wantHi[i], wantLo[i] = crypt(hi[i], lo[i], k)
				}
				crypt8(&hi, &lo, &keys, c.n)
				if hi != wantHi || lo != wantLo {
					t.Fatalf("Camellia-%d: eight blocks differ from one at a time", 8*keyLen)
				}
			}
		}
	}
}

// pieces cuts n bytes into random lengths that are multiples of unit.
func pieces(r *rand.Rand, n, unit int) []int {
	var out []int
	for n > 0 {
		k := min(n, unit*r.IntN(400/unit))
		out = append(out, k)
		n -= k
	}
	return out
}

func TestModes(t *testing.T) {
	src := rand.NewChaCha8([32]byte{2})
	r := rand.New(src)
	// Counters that carry into the high half, wrap around, or do neither.
	ivs := [][]byte{
		random(src, 16),
		append(random(src, 8), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfc),
		bytes.Repeat([]byte{0xff}, 16),
	}
	modes := []struct {
		name string
		unit int
		new  func(b cipher.Block, iv []byte) func(dst, src []byte)
	}{
		{"CTR", 1, func(b cipher.Block, iv []byte) func(dst, src []byte) {
			return cipher.NewCTR(b, iv).XORKeyStream
		}},
		{"CBC decryption", 16, func(b cipher.Block, iv []byte) func(dst, src []byte) {
			return cipher.NewCBCDecrypter(b, iv).CryptBlocks
		}},
		{"CFB decryption", 1, func(b cipher.Block, iv []byte) func(dst, src []byte) {
			if c, ok := b.(*block); ok {
				return c.NewCFBDecrypter(iv).XORKeyStream
			}
			//lint:ignore SA1019 the generic mode is the reference
			return cipher.NewCFBDecrypter(b, iv).XORKeyStream
		}},
	}
	for _, keyLen := range []int{16, 24, 32} {
		b, err := NewCipher(random(src, keyLen))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range modes {
			for _, iv := range ivs {
				const size = 2048
				in := random(src, size)
				want := make([]byte, size)
				m.new(plain{b}, iv)(want, in)
				// Every short length, in one call.
				for n := 0; n <= 20*BlockSize; n += m.unit {
					got := make([]byte, n)
					m.new(b, iv)(got, in[:n])
					if !bytes.Equal(got, want[:n]) {
						t.Fatalf("%s: %d bytes differ", m.name, n)
					}
				}
				// Random pieces, in place and at odd addresses.
				for range 20 {
					off := r.IntN(8)
					buf := make([]byte, off+size)
					copy(buf[off:], in)
					crypt := m.new(b, iv)
					at := off
					for _, n := range pieces(r, size, m.unit) {
						if r.IntN(2) == 0 {
							crypt(buf[at:at+n], buf[at:at+n])
						} else {
							got := make([]byte, n+3)
							crypt(got[3:], buf[at:at+n])
							copy(buf[at:], got[3:])
						}
						at += n
					}
					if !bytes.Equal(buf[off:], want) {
						t.Fatalf("%s: pieces differ", m.name)
					}
				}
			}
		}
	}
}

func panicOf(f func()) (value any) {
	defer func() { value = recover() }()
	f()
	return nil
}

func TestModePanics(t *testing.T) {
	b, err := NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	iv, buf := make([]byte, 16), make([]byte, 64)
	// crypto/cipher must still ask for these modes, or the speed is lost.
	if _, ok := cipher.NewCTR(b, iv).(*ctr); !ok {
		t.Error("cipher.NewCTR did not call NewCTR")
	}
	if _, ok := cipher.NewCBCDecrypter(b, iv).(*cbcDecrypter); !ok {
		t.Error("cipher.NewCBCDecrypter did not call NewCBCDecrypter")
	}
	cases := map[string]func(b cipher.Block){
		"CTR short IV":     func(b cipher.Block) { cipher.NewCTR(b, iv[:15]) },
		"CTR long IV":      func(b cipher.Block) { cipher.NewCTR(b, buf[:17]) },
		"CTR short output": func(b cipher.Block) { cipher.NewCTR(b, iv).XORKeyStream(buf[:1], buf[:2]) },
		"CTR overlap":      func(b cipher.Block) { cipher.NewCTR(b, iv).XORKeyStream(buf[1:], buf[:20]) },
		"CTR overlap past": func(b cipher.Block) { cipher.NewCTR(b, iv).XORKeyStream(buf[30:], buf[:20]) },
		"CFB IV": func(b cipher.Block) {
			if c, ok := b.(*block); ok {
				c.NewCFBDecrypter(iv[:15])
				return
			}
			//lint:ignore SA1019 the generic mode is the reference
			cipher.NewCFBDecrypter(b, iv[:15])
		},
		"CBC IV":           func(b cipher.Block) { cipher.NewCBCDecrypter(b, iv[:15]) },
		"CBC partial":      func(b cipher.Block) { cipher.NewCBCDecrypter(b, iv).CryptBlocks(buf, buf[:17]) },
		"CBC short output": func(b cipher.Block) { cipher.NewCBCDecrypter(b, iv).CryptBlocks(buf[:16], buf[:32]) },
		"CBC overlap":      func(b cipher.Block) { cipher.NewCBCDecrypter(b, iv).CryptBlocks(buf[1:], buf[:32]) },
		"CBC SetIV": func(b cipher.Block) {
			cipher.NewCBCDecrypter(b, iv).(interface{ SetIV([]byte) }).SetIV(iv[:2])
		},
	}
	for name, f := range cases {
		got, want := panicOf(func() { f(b) }), panicOf(func() { f(plain{b}) })
		if got != want {
			t.Errorf("%s: panic %v, generic mode %v", name, got, want)
		}
	}
}
