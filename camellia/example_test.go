package camellia_test

import (
	"encoding/hex"
	"fmt"

	"recursiveai.org/go/onecrypto/camellia"
)

func Example() {
	// The 128-bit example of RFC 3713, appendix A.
	key, _ := hex.DecodeString("0123456789abcdeffedcba9876543210")
	block, err := camellia.NewCipher(key)
	if err != nil {
		panic(err)
	}
	out := make([]byte, camellia.BlockSize)
	block.Encrypt(out, key)
	fmt.Printf("%x\n", out)
	block.Decrypt(out, out)
	fmt.Printf("%x\n", out)
	// Output:
	// 67673138549669730857065648eabe43
	// 0123456789abcdeffedcba9876543210
}
