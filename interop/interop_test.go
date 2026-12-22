package interop

import (
	"bytes"
	"crypto/cipher"
	"math/rand/v2"
	"testing"

	xargon2 "golang.org/x/crypto/argon2"
	xblowfish "golang.org/x/crypto/blowfish"

	"recursiveai.org/go/onecrypto/argon2"
	"recursiveai.org/go/onecrypto/legacy"
)

func random(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// golang.org/x/crypto offers Argon2i and Argon2id without secret or data.
func TestArgon2(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for n := range 600 {
		lanes := 1 + r.Uint32N(8)
		passes := 1 + r.Uint32N(4)
		memory := 8*lanes + r.Uint32N(2048)
		keyLen := 4 + r.IntN(200)
		password, salt := random(r, r.IntN(100)), random(r, 8+r.IntN(40))
		mode, other := argon2.ID, xargon2.IDKey
		if n%2 == 1 {
			mode, other = argon2.I, xargon2.Key
		}
		want := other(password, salt, passes, memory, uint8(lanes), uint32(keyLen))
		got, err := argon2.Key(password, salt, argon2.Params{Mode: mode, Passes: passes, Memory: memory, Lanes: lanes}, keyLen)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%v passes=%d memory=%d lanes=%d length=%d: tags differ", mode, passes, memory, lanes, keyLen)
		}
	}
}

func TestBlowfish(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for n := range 2000 {
		key := random(r, 4+n%53)
		theirs, err := xblowfish.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		ours, err := legacy.NewBlowfish(key)
		if err != nil {
			t.Fatal(err)
		}
		ct := random(r, 8)
		want, got := make([]byte, 8), make([]byte, 8)
		theirs.Decrypt(want, ct)
		ours.Decrypt(got, ct)
		if !bytes.Equal(got, want) {
			t.Fatalf("key of %d bytes: blocks differ", len(key))
		}

		iv, plain := random(r, 8), random(r, r.IntN(100))
		data := make([]byte, len(plain))
		cipher.NewCFBEncrypter(theirs, iv).XORKeyStream(data, plain)
		s, err := legacy.NewCFBDecrypter(ours, iv)
		if err != nil {
			t.Fatal(err)
		}
		s.XORKeyStream(data, data)
		if !bytes.Equal(data, plain) {
			t.Fatalf("key of %d bytes: CFB plaintexts differ", len(key))
		}
	}
}
