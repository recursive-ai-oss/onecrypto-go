package online

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A transport of the fetcher's own offers HTTP/2, so it has to speak it.
func TestTrustedFetchOfHTTP2Server(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(r.Proto))
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	f := New(nil)
	defer f.CloseIdleConnections()
	// The server's certificate, without replacing the configuration.
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for _, rt := range []http.RoundTripper{f.trusted, f.guarded} {
		if c := rt.(*http.Transport).TLSClientConfig; c != nil {
			c.RootCAs = roots
		}
	}
	res, err := f.Do(context.Background(), &Request{URL: server.URL, Trusted: true})
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Body) != "HTTP/2.0" {
		t.Fatalf("spoke %s", res.Body)
	}
}
