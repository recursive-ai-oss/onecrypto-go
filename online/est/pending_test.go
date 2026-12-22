package est

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"
)

// RFC 7030 4.2.3: the same request is sent again, so the caller must get it
// back, with its key.
func TestPendingKeepsTheKey(t *testing.T) {
	var sent int
	c := client(func(*http.Request) (int, http.Header, []byte) {
		sent++
		return 202, http.Header{"Retry-After": {"60"}}, nil
	})
	_, _, err := Enroll(context.Background(), c, "a.test")
	var pending *PendingError
	if !errors.As(err, &pending) || pending.Key == nil || len(pending.Request) == 0 {
		t.Fatal(err)
	}
	want, err := c.requested(pending.Request)
	if err != nil || !bytes.Contains(pending.Request, want.PublicKey) {
		t.Fatal(err)
	}
	if r, err := c.Enroll(context.Background(), pending.Request); err != nil || !r.Pending || sent != 2 {
		t.Fatal(r, err, sent)
	}
}
