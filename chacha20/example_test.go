package chacha20_test

import (
	"fmt"

	"recursiveai.org/go/onecrypto/chacha20"
)

// A protocol that numbers its packets uses the number as the nonce. The cipher
// only hides: the protocol must authenticate the result.
func Example() {
	key := make([]byte, chacha20.KeySize) // use a random key
	nonce := make([]byte, chacha20.NonceSizeOriginal)
	c, err := chacha20.NewCipher(key, nonce)
	if err != nil {
		panic(err)
	}
	keystream := make([]byte, 8)
	c.XORKeyStream(keystream, keystream)
	fmt.Printf("%x\n", keystream)
	// Output: 76b8e0ada0f13d90
}
