package camellia_test

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/camellia"
	"recursiveai.org/go/onecrypto/internal/wycheproof"
)

func TestRFC3713(t *testing.T) {
	plain, _ := hex.DecodeString("0123456789abcdeffedcba9876543210")
	for _, v := range []struct{ key, want string }{
		{"0123456789abcdeffedcba9876543210", "67673138549669730857065648eabe43"},
		{"0123456789abcdeffedcba98765432100011223344556677", "b4993401b3e996f84ee5cee7d79b09b9"},
		{"0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff", "9acc237dff16d76c20ef7c919e3a7509"},
	} {
		key, _ := hex.DecodeString(v.key)
		b, err := camellia.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 16)
		b.Encrypt(got, plain)
		if hex.EncodeToString(got) != v.want {
			t.Errorf("Camellia-%d: Encrypt = %x", 8*len(key), got)
		}
		b.Decrypt(got, got)
		if !bytes.Equal(got, plain) {
			t.Errorf("Camellia-%d: Decrypt = %x", 8*len(key), got)
		}
	}
}

func TestKeySize(t *testing.T) {
	for _, n := range []int{0, 15, 17, 23, 31, 33} {
		if _, err := camellia.NewCipher(make([]byte, n)); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
}

// Wycheproof's CBC file pads with PKCS #7; the padding is checked here, since
// only the cipher is under test.
func TestWycheproofCBC(t *testing.T) {
	var file struct {
		TestGroups []struct {
			Tests []struct {
				ID     int            `json:"tcId"`
				Key    wycheproof.Hex `json:"key"`
				IV     wycheproof.Hex `json:"iv"`
				Msg    wycheproof.Hex `json:"msg"`
				CT     wycheproof.Hex `json:"ct"`
				Result string         `json:"result"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	wycheproof.Load(t, "testdata/camellia_cbc_pkcs5_test.json", &file)
	ran := 0
	for _, g := range file.TestGroups {
		for _, v := range g.Tests {
			if v.Result != "valid" {
				continue
			}
			ran++
			b, err := camellia.NewCipher(v.Key)
			if err != nil {
				t.Fatal(err)
			}
			pad := 16 - len(v.Msg)%16
			padded := append(bytes.Clone(v.Msg), bytes.Repeat([]byte{byte(pad)}, pad)...)
			got := make([]byte, len(padded))
			cipher.NewCBCEncrypter(b, v.IV).CryptBlocks(got, padded)
			if !bytes.Equal(got, v.CT) {
				t.Errorf("tcId %d: ciphertext differs", v.ID)
			}
			cipher.NewCBCDecrypter(b, v.IV).CryptBlocks(got, v.CT)
			if !bytes.Equal(got, padded) {
				t.Errorf("tcId %d: plaintext differs", v.ID)
			}
		}
	}
	if ran == 0 {
		t.Fatal("no vectors")
	}
}
