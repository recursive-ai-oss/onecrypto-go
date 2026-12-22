package onecrypto_test

import (
	"errors"
	"fmt"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/der"
)

func Example_errors() {
	_, _, err := der.Parse([]byte{0x30, 0x05})
	fmt.Println(errors.Is(err, onecrypto.ErrFormat))
	fmt.Println(errors.Is(onecrypto.ErrDecryption, onecrypto.ErrWrongKey), errors.Is(onecrypto.ErrDecryption, onecrypto.ErrTampered))
	// Output:
	// true
	// true true
}
