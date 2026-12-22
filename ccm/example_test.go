package ccm_test

import (
	"crypto/aes"
	"crypto/rand"
	"fmt"

	"recursiveai.org/go/onecrypto/ccm"
)

func Example() {
	key := make([]byte, 32)
	rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := ccm.New(block)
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
