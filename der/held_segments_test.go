package der_test

import (
	"encoding/hex"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto/der"
)

// X.690 9.2: CER writes a string of at most 1000 octets in primitive form.
func TestCERShortConstructedString(t *testing.T) {
	long := "048203e8" + hex.EncodeToString(make([]byte, 1000))
	data, err := hex.DecodeString("2480" + long + "0000")
	if err != nil {
		t.Fatal(err)
	}
	_, err = der.Options{CER: true}.Decode(data)
	var se *der.SyntaxError
	if !errors.As(err, &se) || se.Reason != der.ReasonConstructed || se.Offset != 0 {
		t.Errorf("%v %+v", err, se)
	}
}
