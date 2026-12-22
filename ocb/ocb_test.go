package ocb_test

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/internal/wycheproof"
	"recursiveai.org/go/onecrypto/ocb"
)

func newAES(t testing.TB, key []byte, nonceSize, tagSize int) cipher.AEAD {
	t.Helper()
	b, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	a, err := ocb.NewWithSizes(b, nonceSize, tagSize)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestRFC7253Samples(t *testing.T) {
	f, err := os.Open("testdata/rfc7253.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var key []byte
	v := map[string][]byte{}
	count := 0
	for s := bufio.NewScanner(f); s.Scan(); {
		if strings.HasPrefix(s.Text(), "#") {
			continue
		}
		name, value, _ := strings.Cut(s.Text(), " ")
		b, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		if name == "K" {
			key = b
			continue
		}
		v[name] = b
		if name != "C" {
			continue
		}
		count++
		a := newAES(t, key, len(v["N"]), len(b)-len(v["P"]))
		if got := a.Seal(nil, v["N"], v["P"], v["A"]); !bytes.Equal(got, b) {
			t.Errorf("sample %d: Seal = %x", count, got)
		}
		if got, err := a.Open(nil, v["N"], b, v["A"]); err != nil || !bytes.Equal(got, v["P"]) {
			t.Errorf("sample %d: Open: %v", count, err)
		}
	}
	if count != 17 {
		t.Fatalf("%d samples", count)
	}
}

// The second test of RFC 7253 Appendix A covers every length up to 127 bytes for
// each key and tag size.
func TestRFC7253Iterated(t *testing.T) {
	for _, c := range []struct {
		keyLen, tagLen int
		want           string
	}{
		{128, 128, "67E944D23256C5E0B6C61FA22FDF1EA2"},
		{192, 128, "F673F2C3E7174AAE7BAE986CA9F29E17"},
		{256, 128, "D90EB8E9C977C88B79DD793D7FFA161C"},
		{128, 96, "77A3D8E73589158D25D01209"},
		{192, 96, "05D56EAD2752C86BE6932C5E"},
		{256, 96, "5458359AC23B0CBA9E6330DD"},
		{128, 64, "192C9B7BD90BA06A"},
		{192, 64, "0066BC6E0EF34E24"},
		{256, 64, "7D4EA5D445501CBE"},
	} {
		key := make([]byte, c.keyLen/8)
		key[len(key)-1] = byte(c.tagLen)
		a := newAES(t, key, 12, c.tagLen/8)
		nonce := func(i int) []byte {
			n := make([]byte, 12)
			binary.BigEndian.PutUint32(n[8:], uint32(i))
			return n
		}
		var all []byte
		for i := range 128 {
			s := make([]byte, i)
			all = a.Seal(all, nonce(3*i+1), s, s)
			all = a.Seal(all, nonce(3*i+2), s, nil)
			all = a.Seal(all, nonce(3*i+3), nil, s)
		}
		want, _ := hex.DecodeString(c.want)
		if got := a.Seal(nil, nonce(385), nil, all); !bytes.Equal(got, want) {
			t.Errorf("AES-%d tag %d: %X", c.keyLen, c.tagLen, got)
		}
	}
}

func TestProperties(t *testing.T) {
	for _, sizes := range [][2]int{{12, 16}, {15, 16}, {1, 8}} {
		wycheproof.CheckAEAD(t, newAES(t, make([]byte, 16), sizes[0], sizes[1]))
	}
}

func TestSizes(t *testing.T) {
	b, _ := aes.NewCipher(make([]byte, 16))
	for _, sizes := range [][2]int{{0, 16}, {16, 16}, {12, 7}, {12, 17}} {
		if _, err := ocb.NewWithSizes(b, sizes[0], sizes[1]); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("sizes %v: %v", sizes, err)
		}
	}
	small, _ := des.NewTripleDESCipher(make([]byte, 24))
	if _, err := ocb.New(small); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Errorf("8-byte block: %v", err)
	}
}
