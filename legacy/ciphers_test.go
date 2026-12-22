package legacy

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/camellia"
	"recursiveai.org/go/onecrypto/internal/errs"
)

func newCipher(name string, key []byte) (Cipher, error) {
	wrap := func(b cipher.Block, err error) (Cipher, error) {
		if err != nil {
			return nil, err
		}
		return FromBlock(b), nil
	}
	switch name {
	case "IDEA":
		return NewIDEA(key)
	case "3DES":
		return wrap(des.NewTripleDESCipher(key))
	case "CAST5":
		return NewCAST5(key)
	case "BLOWFISH":
		return NewBlowfish(key)
	case "TWOFISH":
		return NewTwofish(key)
	case "CAMELLIA128", "CAMELLIA192", "CAMELLIA256":
		return wrap(camellia.NewCipher(key))
	}
	return wrap(aes.NewCipher(key))
}

// check enciphers plain under key and expects want, and the reverse.
func check(t *testing.T, name, key, plain, want string) {
	t.Helper()
	c, err := newCipher(name, unhex(t, key))
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, c.BlockSize())
	c.encrypt(got, unhex(t, plain))
	if !bytes.Equal(got, unhex(t, want)) {
		t.Errorf("%s key %s: encrypt = %x", name, key, got)
	}
	c.Decrypt(got, unhex(t, want))
	if !bytes.Equal(got, unhex(t, plain)) {
		t.Errorf("%s key %s: decrypt = %x", name, key, got)
	}
}

func TestCAST5Vectors(t *testing.T) {
	n := 0
	for _, line := range lines(t, "testdata/cast5-rfc2144.txt") {
		if v := strings.Fields(line); len(v) == 3 && v[0] != "#" {
			check(t, "CAST5", v[0], v[1], v[2])
			n++
		}
	}
	if n != 3 {
		t.Fatalf("%d vectors", n)
	}
}

// RFC 2144 appendix B.2.
func TestCAST5Maintenance(t *testing.T) {
	if testing.Short() {
		t.Skip("four million block encryptions")
	}
	a := unhex(t, "0123456712345678234567893456789a")
	b := bytes.Clone(a)
	for range 1000000 {
		k, _ := NewCAST5(b)
		k.encrypt(a, a)
		k.encrypt(a[8:], a[8:])
		k, _ = NewCAST5(a)
		k.encrypt(b, b)
		k.encrypt(b[8:], b[8:])
	}
	if got := hex.EncodeToString(a); got != "eea9d0a249fd3ba6b3436fb89d6dca92" {
		t.Errorf("a = %s", got)
	}
	if got := hex.EncodeToString(b); got != "b2c95eb00c31ad7180ac05b8e83d696e" {
		t.Errorf("b = %s", got)
	}
}

// The known answer of the IDEA proposal, and the property its arithmetic rests
// on.
func TestIDEA(t *testing.T) {
	check(t, "IDEA", "00010002000300040005000600070008", "0000000100020003", "11fbed2b01986de5")
	for x := range 1 << 16 {
		if got := ideaMul(uint16(x), ideaInverse(uint16(x))); got != 1 {
			t.Fatalf("x = %d: x * 1/x = %d", x, got)
		}
		// Against the definition, with 0 standing for 2^16.
		for _, y := range []uint16{0, 1, 2, 0x7fff, 0x8000, 0xffff, uint16(x * 40503)} {
			wide := func(v uint16) uint64 {
				if v == 0 {
					return 1 << 16
				}
				return uint64(v)
			}
			if got, want := ideaMul(uint16(x), y), uint16(wide(uint16(x))*wide(y)%65537); got != want {
				t.Fatalf("%d * %d = %d, want %d", x, y, got, want)
			}
		}
	}
}

func TestTwofishVectors(t *testing.T) {
	var key, plain string
	n := 0
	for _, line := range lines(t, "testdata/twofish-ecb_ival.txt") {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch name {
		case "KEY":
			key = value
		case "PT":
			plain = value
		case "CT":
			check(t, "TWOFISH", key, plain, value)
			n++
		}
	}
	if n != 42 {
		t.Fatalf("%d vectors", n)
	}
}

func TestOpenPGPResync(t *testing.T) {
	literal := make([]byte, 100)
	for i := range literal {
		literal[i] = byte(7*i + 3)
	}
	n := 0
	for _, line := range lines(t, "testdata/gnupg-sed.txt") {
		v := strings.Fields(line)
		if len(v) != 3 || v[0] == "#" {
			continue
		}
		n++
		c, err := newCipher(v[0], unhex(t, v[1]))
		if err != nil {
			t.Fatal(err)
		}
		body, bs := unhex(t, v[2]), c.BlockSize()
		for _, piece := range []int{len(body), 1, bs, bs + 1, bs + 3} {
			s := NewOpenPGPCFBDecrypter(c)
			got := bytes.Clone(body)
			for off := 0; off < len(got); off += piece {
				end := min(off+piece, len(got))
				s.XORKeyStream(got[off:end], got[off:end])
			}
			if !bytes.Equal(got[bs-2:bs], got[bs:bs+2]) || !bytes.HasSuffix(got, literal) {
				t.Errorf("%s in pieces of %d: wrong plaintext", v[0], piece)
			}
		}
	}
	if n != 9 {
		t.Fatalf("%d messages", n)
	}
}

func TestNewKeySizes(t *testing.T) {
	for name, sizes := range map[string][]int{
		"CAST5":   {0, 4, 17},
		"IDEA":    {0, 15, 17, 32},
		"TWOFISH": {0, 8, 15, 20, 33},
	} {
		for _, n := range sizes {
			_, err := newCipher(name, make([]byte, n))
			var size KeySizeError
			if !errors.As(err, &size) || !errors.Is(err, errs.ErrFormat) {
				t.Errorf("%s with %d bytes: %v", name, n, err)
			}
		}
	}
}

func TestUnpadPKCS7(t *testing.T) {
	for n := range 40 {
		data := bytes.Repeat([]byte{0x42}, n)
		pad := 16 - n%16
		padded := append(bytes.Clone(data), bytes.Repeat([]byte{byte(pad)}, pad)...)
		got, err := UnpadPKCS7(padded, 16)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("length %d: %v", n, err)
		}
	}
	// Every last block of the form "filler, then k times v".
	block := make([]byte, 8)
	for v := range 256 {
		for k := range 9 {
			for i := range block {
				block[i] = byte(v + 1)
				if i >= 8-k {
					block[i] = byte(v)
				}
			}
			last := int(block[7])
			valid := last >= 1 && last <= 8
			for i := 0; valid && i < last; i++ {
				valid = int(block[7-i]) == last
			}
			_, err := UnpadPKCS7(block, 8)
			if valid != (err == nil) || err != nil && err != errs.ErrDecryption {
				t.Fatalf("%x: %v", block, err)
			}
		}
	}
	for _, c := range []struct{ n, bs int }{{0, 8}, {7, 8}, {9, 8}, {8, 0}, {256, 256}} {
		if _, err := UnpadPKCS7(make([]byte, c.n), c.bs); !errors.Is(err, errs.ErrFormat) {
			t.Errorf("%d bytes, blocks of %d: %v", c.n, c.bs, err)
		}
	}
}

func FuzzUnpadPKCS7(f *testing.F) {
	f.Add([]byte{1, 2, 3, 4, 4, 4, 4, 4}, uint16(8))
	f.Fuzz(func(t *testing.T, data []byte, bs uint16) {
		got, err := UnpadPKCS7(data, int(bs))
		if err == nil && (len(data)-len(got) < 1 || len(data)-len(got) > int(bs)) {
			t.Fatalf("removed %d bytes", len(data)-len(got))
		}
	})
}

// Every cipher inverts itself, on random keys.
func FuzzLegacyCiphers(f *testing.F) {
	f.Add(make([]byte, 32), make([]byte, 16))
	f.Fuzz(func(t *testing.T, key, in []byte) {
		var block [16]byte
		copy(block[:], in)
		for _, name := range []string{"IDEA", "CAST5", "BLOWFISH", "TWOFISH"} {
			c, err := newCipher(name, key)
			if err != nil {
				continue
			}
			got := block
			c.encrypt(got[:], got[:])
			c.Decrypt(got[:], got[:])
			if got != block {
				t.Fatalf("%s: round trip failed with a key of %d bytes", name, len(key))
			}
		}
	})
}
