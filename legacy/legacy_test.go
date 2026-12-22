package legacy

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/internal/blowfish"
	"recursiveai.org/go/onecrypto/internal/errs"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	if s == "-" {
		return []byte{}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func lines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	s := bufio.NewScanner(f)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		if l := strings.TrimSpace(s.Text()); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func decrypt(t testing.TB, s cipher.Stream, err error, ct []byte) []byte {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(ct))
	s.XORKeyStream(out, ct)
	return out
}

func newBlowfish(t testing.TB, key []byte) *Blowfish {
	t.Helper()
	b, err := NewBlowfish(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Eric Young's Blowfish vectors: the single-block table, the table of key
// lengths 1 to 24, and the CBC and CFB64 chaining cases.
func TestEricYoungVectors(t *testing.T) {
	var ecb, setKey int
	var cbcNext, cfbNext, cbcDone, cfbDone bool
	plain := unhex(t, "FEDCBA9876543210") // data[8] of the key length table
	check := func(key, pt, ct []byte) {
		// The engine takes key lengths the public constructor refuses.
		c := blowfish.New(key)
		var got [8]byte
		c.Decrypt(got[:], ct)
		if !bytes.Equal(got[:], pt) {
			t.Errorf("decrypt, key %X: got %X", key, got)
		}
		c.Encrypt(got[:], pt)
		if !bytes.Equal(got[:], ct) {
			t.Errorf("encrypt, key %X: got %X", key, got)
		}
		if len(key) >= 4 {
			newBlowfish(t, key).Decrypt(got[:], ct)
			if !bytes.Equal(got[:], pt) {
				t.Errorf("Blowfish.Decrypt, key %X: got %X", key, got)
			}
		}
	}
	for _, l := range lines(t, "testdata/eric-young.txt") {
		f := strings.Fields(l)
		switch {
		case cbcNext:
			cbcNext = false
			b := newBlowfish(t, unhex(t, "0123456789ABCDEFF0E1D2C3B4A59687"))
			data := unhex(t, f[len(f)-1]) // after "cipher[32]="
			mode, err := NewCBCDecrypter(b, unhex(t, "FEDCBA9876543210"))
			if err != nil {
				t.Fatal(err)
			}
			mode.CryptBlocks(data, data)
			if want := "7654321 Now is the time for \x00\x00\x00\x00"; string(data) != want {
				t.Errorf("CBC: got %q", data)
			}
			cbcDone = true
		case strings.HasPrefix(l, "cbc cipher text"):
			cbcNext = true
		case cfbNext:
			cfbNext = false
			b := newBlowfish(t, unhex(t, "0123456789ABCDEFF0E1D2C3B4A59687"))
			ct := unhex(t, f[0])
			s, err := NewCFBDecrypter(b, unhex(t, "FEDCBA9876543210"))
			got := decrypt(t, s, err, ct)
			if want := "7654321 Now is the time for \x00"; string(got) != want {
				t.Errorf("CFB64: got %q", got)
			}
			cfbDone = true
		case strings.HasPrefix(l, "cfb64 cipher text"):
			cfbNext = true
		case len(f) == 3 && len(f[0]) == 16 && len(f[1]) == 16 && len(f[2]) == 16:
			check(unhex(t, f[0]), unhex(t, f[1]), unhex(t, f[2]))
			ecb++
		case strings.HasPrefix(l, "c=") && strings.Contains(l, "k["):
			check(unhex(t, f[len(f)-1][strings.Index(f[len(f)-1], "=")+1:]), plain, unhex(t, f[0][2:]))
			setKey++
		}
	}
	if ecb != 34 || setKey != 24 || !cbcDone || !cfbDone {
		t.Fatalf("read %d block vectors, %d key length vectors, CBC %v, CFB %v", ecb, setKey, cbcDone, cfbDone)
	}
}

func TestCFBVectors(t *testing.T) {
	n := 0
	for _, l := range lines(t, "testdata/blowfish-cfb.txt") {
		f := strings.Fields(l)
		newMode := NewCFBDecrypter
		if f[0] == "cfb8" {
			newMode = NewCFB8Decrypter
		}
		b := newBlowfish(t, unhex(t, f[1]))
		iv, pt, ct := unhex(t, f[2]), unhex(t, f[3]), unhex(t, f[4])
		// In one piece, in pieces that straddle block boundaries, and in
		// place.
		for _, step := range []int{len(ct) + 1, 1, 3, 7, 8, 9, 13} {
			s, err := newMode(b, iv)
			if err != nil {
				t.Fatal(err)
			}
			buf := bytes.Clone(ct)
			for i := 0; i < len(buf); i += step {
				part := buf[i:min(i+step, len(buf))]
				s.XORKeyStream(part, part)
				s.XORKeyStream(nil, nil)
			}
			if !bytes.Equal(buf, pt) {
				t.Errorf("%s, %d bytes, step %d: wrong plaintext", f[0], len(ct), step)
			}
		}
		n++
	}
	if n != 72 {
		t.Fatalf("%d cases", n)
	}
}

// aesCipher runs the modes over AES, for which NIST publishes CFB examples.
type aesCipher struct{ cipher.Block }

func (a aesCipher) encrypt(dst, src []byte) { a.Encrypt(dst, src) }

// NIST SP 800-38A F.3.7 and F.3.13.
func TestSP80038A(t *testing.T) {
	block, err := aes.NewCipher(unhex(t, "2b7e151628aed2a6abf7158809cf4f3c"))
	if err != nil {
		t.Fatal(err)
	}
	iv := unhex(t, "000102030405060708090a0b0c0d0e0f")
	plain := unhex(t, "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"+
		"30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")

	s, err := NewCFB8Decrypter(aesCipher{block}, iv)
	got := decrypt(t, s, err, unhex(t, "3b79424c9c0dd436bace9e0ed4586a4f32b9"))
	if !bytes.Equal(got, plain[:18]) {
		t.Errorf("CFB8: got %x", got)
	}
	s, err = NewCFBDecrypter(aesCipher{block}, iv)
	got = decrypt(t, s, err, unhex(t, "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"+
		"26751f67a3cbb140b1808cf187a4f4dfc04b05357c5d1c0eeac4c66f9ff7f2e6"))
	if !bytes.Equal(got, plain) {
		t.Errorf("CFB128: got %x", got)
	}
}

// A file written by another program: full-block CFB, whatever its
// specification says.
func TestLibreOfficeSample(t *testing.T) {
	v := map[string][]byte{}
	for _, l := range lines(t, "testdata/libreoffice-blowfish.txt") {
		f := strings.Fields(l)
		v[f[0]] = unhex(t, f[1])
	}
	start := sha1.Sum([]byte("secret123"))
	key, err := pbkdf2.Key(sha1.New, string(start[:]), v["salt"], 100000, 16)
	if err != nil {
		t.Fatal(err)
	}
	b := newBlowfish(t, key)
	s, err := NewCFBDecrypter(b, v["iv"])
	plain := decrypt(t, s, err, v["ciphertext"])
	sum := sha1.Sum(plain[:min(1024, len(plain))])
	if !bytes.Equal(sum[:], v["checksum"]) {
		t.Fatal("checksum mismatch")
	}
	xml, err := io.ReadAll(flate.NewReader(bytes.NewReader(plain)))
	if err != nil || !bytes.Contains(xml, []byte("hello blowfish")) {
		t.Fatalf("inflate: %v", err)
	}
}

func TestKeyAndIVSizes(t *testing.T) {
	for n := range 100 {
		b, err := NewBlowfish(make([]byte, n))
		if n >= 4 && n <= 56 {
			if err != nil || b.BlockSize() != BlowfishBlockSize {
				t.Errorf("key of %d bytes: %v", n, err)
			}
			continue
		}
		var ke KeySizeError
		if b != nil || !errors.As(err, &ke) || int(ke) != n || !errors.Is(err, errs.ErrFormat) {
			t.Errorf("key of %d bytes: %v", n, err)
		}
	}
	b := newBlowfish(t, make([]byte, 16))
	for _, n := range []int{0, 7, 9} {
		mode, err := NewCBCDecrypter(b, make([]byte, n))
		var ie IVSizeError
		if mode != nil || !errors.As(err, &ie) || int(ie) != n || !errors.Is(err, errs.ErrFormat) {
			t.Errorf("CBC IV of %d bytes: %v", n, err)
		}
	}
	for _, newMode := range []func(Cipher, []byte) (cipher.Stream, error){NewCFBDecrypter, NewCFB8Decrypter} {
		for _, n := range []int{0, 7, 9, 16} {
			s, err := newMode(b, make([]byte, n))
			var ie IVSizeError
			if s != nil || !errors.As(err, &ie) || int(ie) != n {
				t.Errorf("IV of %d bytes: %v", n, err)
			}
		}
	}
}

func mustPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s did not panic", what)
		}
	}()
	f()
}

func TestShortBuffers(t *testing.T) {
	b := newBlowfish(t, make([]byte, 16))
	mustPanic(t, "short source", func() { b.Decrypt(make([]byte, 8), make([]byte, 7)) })
	mustPanic(t, "short destination", func() { b.Decrypt(make([]byte, 7), make([]byte, 8)) })
	for _, newMode := range []func(Cipher, []byte) (cipher.Stream, error){NewCFBDecrypter, NewCFB8Decrypter} {
		s, err := newMode(b, make([]byte, 8))
		if err != nil {
			t.Fatal(err)
		}
		mustPanic(t, "short stream output", func() { s.XORKeyStream(make([]byte, 3), make([]byte, 4)) })
	}
}

// Decrypting in two pieces gives what decrypting in one does, and the IV is not
// kept by reference.
func FuzzCFB(f *testing.F) {
	f.Add([]byte("0123456789abcdef"), []byte("initvect"), []byte("some ciphertext here"), 5)
	f.Add([]byte("key!"), make([]byte, 8), []byte{}, 0)
	f.Add([]byte("abc"), make([]byte, 9), []byte{1}, -1)
	f.Fuzz(func(t *testing.T, key, iv, ct []byte, split int) {
		b, err := NewBlowfish(key)
		if err != nil {
			return
		}
		for _, newMode := range []func(Cipher, []byte) (cipher.Stream, error){NewCFBDecrypter, NewCFB8Decrypter} {
			s, err := newMode(b, iv)
			if err != nil {
				return
			}
			whole := make([]byte, len(ct))
			s.XORKeyStream(whole, ct)

			ivCopy := bytes.Clone(iv)
			s, err = newMode(b, ivCopy)
			if err != nil {
				t.Fatal(err)
			}
			clear(ivCopy)
			at := 0
			if len(ct) > 0 {
				at = int(uint(split) % uint(len(ct)+1))
			}
			parts := make([]byte, len(ct))
			s.XORKeyStream(parts[:at], ct[:at])
			s.XORKeyStream(parts[at:], ct[at:])
			if !bytes.Equal(whole, parts) {
				t.Fatal("result depends on how the input was split")
			}
		}
	})
}

// Reading a Blowfish-encrypted value. The example is the CFB64 case of Eric
// Young's test vectors.
func Example() {
	key := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87}
	iv := []byte{0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10}
	data, _ := hex.DecodeString("e73214a2822139caf26ecf6d2eb9e76e3da3de04d1517200519d57a6")

	block, err := NewBlowfish(key)
	if err != nil {
		panic(err)
	}
	stream, err := NewCFBDecrypter(block, iv) // or NewCFB8Decrypter
	if err != nil {
		panic(err)
	}
	stream.XORKeyStream(data, data)
	fmt.Printf("%s\n", data)
	// Output: 7654321 Now is the time for
}
