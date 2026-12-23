package est

import (
	"context"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
)

// RFC 7030 4.4.2: the certificate is for the key that comes with it.
func TestServerKeyGenMismatch(t *testing.T) {
	_, other, csr, reply := keyGenReplies(t)
	if _, err := client(reply(other, "\r\n--x--\r\n")).ServerKeyGen(context.Background(), csr, nil); !errors.Is(err, onecrypto.ErrTampered) {
		t.Error("another key:", err)
	}
}
