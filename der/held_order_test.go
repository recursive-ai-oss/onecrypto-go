package der_test

import (
	"testing"

	"recursiveai.org/go/onecrypto"
)

func TestSetOrder(t *testing.T) {
	// X.690 11.6: DER sorts the components of a SET OF.
	checkParseRules(t, []parseRule{
		{"set order", "3106020102020101", nil, onecrypto.ErrFormat},
	})
}
