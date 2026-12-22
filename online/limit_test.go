package online_test

import (
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"recursiveai.org/go/onecrypto/online"
)

func TestLargestResponseLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "body")
	}))
	defer server.Close()
	f := online.New(&online.Options{MaxResponseBytes: math.MaxInt64})
	res, err := f.Do(context.Background(), &online.Request{URL: server.URL, Trusted: true, MaxResponseBytes: math.MaxInt64})
	if err != nil || string(res.Body) != "body" {
		t.Fatalf("%q %v", res.Body, err)
	}
}
