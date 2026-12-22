package legacy_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/legacy"
)

// The test vectors of RFC 2268 section 5.
func TestRC2(t *testing.T) {
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, v := range []struct {
		key           string
		effective     int
		plain, cipher string
	}{
		{"00000000 00000000", 63, "00000000 00000000", "ebb773f9 93278eff"},
		{"ffffffff ffffffff", 64, "ffffffff ffffffff", "278b27e4 2e2f0d49"},
		{"30000000 00000000", 64, "10000000 00000001", "30649edf 9be7d2c2"},
		{"88", 64, "00000000 00000000", "61a8a244 adacccf0"},
		{"88bca90e 90875a", 64, "00000000 00000000", "6ccf4308 974c267f"},
		{"88bca90e 90875a7f 0f79c384 627bafb2", 64, "00000000 00000000", "1a807d27 2bbe5db1"},
		{"88bca90e 90875a7f 0f79c384 627bafb2", 128, "00000000 00000000", "2269552a b0f85ca6"},
		{"88bca90e 90875a7f 0f79c384 627bafb2 16f80a6f 85920584 c42fceb0 be255daf 1e", 129, "00000000 00000000", "5b78d3a4 3dfff1f1"},
	} {
		c, err := legacy.NewRC2(unhex(v.key), v.effective)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 8)
		c.Decrypt(got, unhex(v.cipher))
		if !bytes.Equal(got, unhex(v.plain)) {
			t.Errorf("key %s/%d: %x", v.key, v.effective, got)
		}
		// CFB runs the forward function: with a zero plaintext block, the
		// keystream of the first block is the encrypted IV.
		s, err := legacy.NewCFBDecrypter(c, unhex(v.plain))
		if err != nil {
			t.Fatal(err)
		}
		s.XORKeyStream(got, make([]byte, 8))
		if !bytes.Equal(got, unhex(v.cipher)) {
			t.Errorf("key %s/%d: encrypt %x", v.key, v.effective, got)
		}
	}
	for _, bad := range []struct{ key, effective int }{{0, 64}, {129, 64}, {8, 0}, {8, 1025}} {
		if _, err := legacy.NewRC2(make([]byte, bad.key), bad.effective); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(bad, err)
		}
	}
}
