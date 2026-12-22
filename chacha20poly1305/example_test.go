package chacha20poly1305_test

import (
	"crypto/rand"
	"fmt"

	"recursiveai.org/go/onecrypto/chacha20poly1305"
)

func Example() {
	key := make([]byte, 32)
	rand.Read(key)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)

	sealed := aead.Seal(nil, nonce, []byte("attack at dawn"), []byte("header"))
	plaintext, err := aead.Open(nil, nonce, sealed, []byte("header"))
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plaintext))
	// Output: attack at dawn
}
