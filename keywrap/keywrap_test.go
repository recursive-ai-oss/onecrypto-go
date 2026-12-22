package keywrap_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/keywrap"
)

func unhex(t testing.TB, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func block(t testing.TB, key []byte) cipher.Block {
	b, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type function = func(cipher.Block, []byte) ([]byte, error)

func check(t *testing.T, name string, wrap, unwrap function, kek, key, wrapped []byte) {
	t.Helper()
	b := block(t, kek)
	got, err := wrap(b, key)
	if err != nil || !bytes.Equal(got, wrapped) {
		t.Errorf("%s: wrap %x, %v", name, got, err)
	}
	got, err = unwrap(b, wrapped)
	if err != nil || !bytes.Equal(got, key) {
		t.Errorf("%s: unwrap %x, %v", name, got, err)
	}
	for i := range len(wrapped) * 8 {
		damaged := bytes.Clone(wrapped)
		damaged[i/8] ^= 1 << (i % 8)
		if got, err := unwrap(b, damaged); got != nil || err != onecrypto.ErrDecryption {
			t.Fatalf("%s: bit %d: %x, %v", name, i, got, err)
		}
	}
	other := bytes.Clone(kek)
	other[0] ^= 1
	if _, err := unwrap(block(t, other), wrapped); !errors.Is(err, onecrypto.ErrWrongKey) || !errors.Is(err, onecrypto.ErrTampered) {
		t.Errorf("%s: wrong key: %v", name, err)
	}
	for n := range len(wrapped) {
		if _, err := unwrap(b, wrapped[:n]); err == nil {
			t.Errorf("%s: %d bytes accepted", name, n)
		}
	}
}

func TestRFC3394(t *testing.T) {
	const kek = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	const key = "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f"
	for _, v := range []struct {
		section  string
		kek, key int
		wrapped  string
	}{
		{"4.1", 16, 16, "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"},
		{"4.2", 24, 16, "96778b25ae6ca435f92b5b97c050aed2468ab8a17ad84e5d"},
		{"4.3", 32, 16, "64e8c3f9ce0f5ba263e9777905818a2a93c8191e7d6e8ae7"},
		{"4.4", 24, 24, "031d33264e15d33268f24ec260743edce1c6c7ddee725a936ba814915c6762d2"},
		{"4.5", 32, 24, "a8f9bc1612c68b3ff6e6f4fbe30e71e4769c8b80a32cb8958cd5d17d6b254da1"},
		{"4.6", 32, 32, "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21"},
	} {
		check(t, v.section, keywrap.Wrap, keywrap.Unwrap, unhex(t, kek)[:v.kek], unhex(t, key)[:v.key], unhex(t, v.wrapped))
	}
}

func TestRFC5649(t *testing.T) {
	kek := unhex(t, "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8")
	check(t, "20 octets", keywrap.WrapPadded, keywrap.UnwrapPadded, kek,
		unhex(t, "c37b7e6492584340bed12207808941155068f738"),
		unhex(t, "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a"))
	check(t, "7 octets", keywrap.WrapPadded, keywrap.UnwrapPadded, kek,
		unhex(t, "466f7250617369"), unhex(t, "afbeb0f07dfbf5419200f2ccb50bb24f"))
}

func TestWycheproof(t *testing.T) {
	for file, f := range map[string]struct{ wrap, unwrap function }{
		"testdata/aes_wrap_test.json": {keywrap.Wrap, keywrap.Unwrap},
		"testdata/aes_kwp_test.json":  {keywrap.WrapPadded, keywrap.UnwrapPadded},
	} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			NumberOfTests int
			TestGroups    []struct {
				Tests []struct {
					TcID                 int
					Key, Msg, Ct, Result string
				}
			}
		}
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
		ran := 0
		for _, g := range v.TestGroups {
			for _, c := range g.Tests {
				ran++
				b := block(t, unhex(t, c.Key))
				msg, ct := unhex(t, c.Msg), unhex(t, c.Ct)
				got, err := f.unwrap(b, ct)
				switch {
				case c.Result == "invalid" && err == nil:
					t.Errorf("%s %d: accepted", file, c.TcID)
				case c.Result == "valid" && (err != nil || !bytes.Equal(got, msg)):
					t.Errorf("%s %d: unwrap %x, %v", file, c.TcID, got, err)
				case c.Result == "valid":
					if got, err := f.wrap(b, msg); err != nil || !bytes.Equal(got, ct) {
						t.Errorf("%s %d: wrap %x, %v", file, c.TcID, got, err)
					}
				case err == nil && !bytes.Equal(got, msg):
					t.Errorf("%s %d: acceptable, wrong result", file, c.TcID)
				}
			}
		}
		if ran != v.NumberOfTests {
			t.Errorf("%s: ran %d of %d", file, ran, v.NumberOfTests)
		}
	}
}

func FuzzUnwrap(f *testing.F) {
	b := block(f, make([]byte, 16))
	for _, n := range []int{7, 16, 24} {
		if w, err := keywrap.WrapPadded(b, make([]byte, n)); err == nil {
			f.Add(w)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		// What unwraps must wrap to the same octets.
		if key, err := keywrap.Unwrap(b, data); err == nil {
			if again, err := keywrap.Wrap(b, key); err != nil || !bytes.Equal(again, data) {
				t.Fatal("Unwrap does not reverse Wrap", err)
			}
		}
		if key, err := keywrap.UnwrapPadded(b, data); err == nil {
			if again, err := keywrap.WrapPadded(b, key); err != nil || !bytes.Equal(again, data) {
				t.Fatal("UnwrapPadded does not reverse WrapPadded", err)
			}
		}
	})
}

func Example() {
	kek, err := aes.NewCipher(make([]byte, 32)) // a key both sides hold
	if err != nil {
		panic(err)
	}
	wrapped, err := keywrap.Wrap(kek, []byte("a 16-byte secret"))
	if err != nil {
		panic(err)
	}
	key, err := keywrap.Unwrap(kek, wrapped)
	if err != nil {
		panic(err)
	}
	fmt.Println(len(wrapped), string(key))
	// Output: 24 a 16-byte secret
}
