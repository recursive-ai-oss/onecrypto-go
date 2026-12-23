package acme_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"recursiveai.org/go/onecrypto/online/acme"
)

func TestHTTP01Handler(t *testing.T) {
	ctx := context.Background()
	h := new(acme.HTTP01Handler)
	s := acme.Solution{Type: acme.HTTP01, HTTPPath: "/.well-known/acme-challenge/abc", HTTPBody: "abc.thumb"}
	get := func(method, path string) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w.Code, w.Body.String()
	}
	if code, _ := get(http.MethodGet, s.HTTPPath); code != 404 {
		t.Fatal("answered before Present", code)
	}
	if err := h.Present(ctx, s); err != nil {
		t.Fatal(err)
	}
	if code, body := get(http.MethodGet, s.HTTPPath); code != 200 || body != s.HTTPBody {
		t.Fatal(code, body)
	}
	for _, path := range []string{"/", "/.well-known/acme-challenge/", s.HTTPPath + "/", s.HTTPPath + "d",
		"/.well-known/acme-challenge/../acme-challenge/abc"} {
		if code, _ := get(http.MethodGet, path); code != 404 {
			t.Fatal(path, code)
		}
	}
	if code, _ := get(http.MethodPost, s.HTTPPath); code != 405 {
		t.Fatal(code)
	}
	if err := h.Present(ctx, acme.Solution{Type: acme.DNS01}); err == nil {
		t.Fatal("took a dns-01 solution")
	}
	if err := h.CleanUp(ctx, s); err != nil {
		t.Fatal(err)
	}
	if code, _ := get(http.MethodGet, s.HTTPPath); code != 404 {
		t.Fatal("answered after CleanUp", code)
	}
}

func ExampleHTTP01Handler() {
	solver := new(acme.HTTP01Handler)
	mux := http.NewServeMux()
	mux.Handle("/.well-known/acme-challenge/", solver) // Served on port 80.
	get := func(ctx context.Context) error {
		cert, err := acme.GetCertificate(ctx, &acme.Config{DirectoryURL: "https://ca.example/directory",
			Names: []string{"www.example"}, AgreeToTerms: true, Solver: solver})
		_ = cert
		return err
	}
	_ = get // Calling it contacts the authority.
	fmt.Println(acme.HTTP01)
	// Output: http-01
}
