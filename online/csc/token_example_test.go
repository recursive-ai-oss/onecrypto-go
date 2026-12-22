package csc_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"

	"recursiveai.org/go/onecrypto/online/csc"
)

// An http token URL is refused unless asked for, here for a stand-in endpoint
// on the same host.
func ExampleTokenOverHTTP() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"access_token":"example"}`)
	}))
	defer server.Close()
	_, err := csc.ClientCredentials(nil, server.URL, "id", "secret")(context.Background(), false)
	fmt.Println(err != nil)
	token, err := csc.ClientCredentials(nil, server.URL, "id", "secret", csc.TokenOverHTTP())(context.Background(), false)
	fmt.Println(token, err)
	// Output:
	// true
	// example <nil>
}
