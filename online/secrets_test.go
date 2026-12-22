package online_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/online/acme"
	"recursiveai.org/go/onecrypto/online/cmp"
	"recursiveai.org/go/onecrypto/online/est"
	"recursiveai.org/go/onecrypto/online/scep"
)

// Errors, configurations and results get logged and stored by reflection.
// Private keys and credential headers stay out of their JSON.
func TestJSONLeavesSecretsOut(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{"Authorization": {"Bearer hidden"}}
	for name, value := range map[string]any{
		"est.PendingError":   error(&est.PendingError{Key: key}),
		"scep.PendingError":  error(&scep.PendingError{Key: key}),
		"acme.Client":        &acme.Client{Key: key},
		"acme.Config":        &acme.Config{AccountKey: key, Key: key},
		"acme.Certificate":   &acme.Certificate{Key: key, AccountKey: key},
		"acme.Request":       &acme.Request{Key: key},
		"cmp.Request":        &cmp.Request{Key: key},
		"cmp.Client":         &cmp.Client{Protection: cmp.Protection{Key: key}},
		"online.TSA":         &online.TSA{Header: header},
		"a struct around it": struct{ Err error }{&est.PendingError{Key: key}},
	} {
		out, err := json.Marshal(value)
		if err != nil {
			t.Error(name, err)
		}
		if strings.Contains(string(out), `"D":`) || strings.Contains(string(out), "hidden") {
			t.Error(name, "writes a secret")
		}
	}
}
