package csc_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/online/csc"
)

// service stands for a signing service; change alters what it answers.
func service(change func(endpoint string, reply map[string]any)) *httptest.Server {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "signer"}}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		panic(err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Hashes [][]byte
		}
		json.NewDecoder(r.Body).Decode(&in)
		endpoint := path.Base(r.URL.Path)
		reply := map[string]any{}
		switch endpoint {
		case "authorize":
			reply["SAD"] = "activation"
		case "signHash":
			var signatures []string
			for _, h := range in.Hashes {
				s, err := ecdsa.SignASN1(rand.Reader, private, h)
				if err != nil {
					panic(err)
				}
				signatures = append(signatures, base64.StdEncoding.EncodeToString(s))
			}
			reply["signatures"] = signatures
		default:
			reply = map[string]any{
				"key":  map[string]any{"status": "enabled", "algo": []string{"1.2.840.10045.4.3.2"}},
				"cert": map[string]any{"certificates": []string{base64.StdEncoding.EncodeToString(certificate)}},
				"auth": map[string]any{"mode": "explicit"}, "SCAL": "1", "multisign": 1,
			}
		}
		if change != nil {
			change(endpoint, reply)
		}
		json.NewEncoder(w).Encode(reply)
	}))
}

func sign(address string) ([]byte, error) {
	client := csc.NewClient(csc.Options{BaseURL: address + "/csc/v2", Token: csc.Token("token"), AllowHTTP: true})
	key, err := client.Key(context.Background(), "mine", csc.KeyOptions{
		AuthData: func(context.Context, *csc.Credential) ([]csc.AuthValue, error) {
			return []csc.AuthValue{{ID: "PIN", Value: "1234"}}, nil
		},
	})
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte("message"))
	return key.Sign(nil, digest[:], crypto.SHA256)
}

func Example() {
	server := service(nil)
	defer server.Close()
	signature, err := sign(server.URL)
	fmt.Println(len(signature) > 60, err)
	// Output: true <nil>
}

func TestHostile(t *testing.T) {
	for name, test := range map[string]struct {
		change func(string, map[string]any)
		want   error
	}{
		"disabled": {func(_ string, r map[string]any) { r["key"] = map[string]any{} }, errs.ErrUnsupported},
		"no multisign": {func(e string, r map[string]any) {
			if e == "info" {
				r["multisign"] = 0
			}
		}, errs.ErrFormat},
		"wrong signature": {func(e string, r map[string]any) {
			if e == "signHash" {
				r["signatures"] = []string{"MAYCAQECAQE="}
			}
		}, errs.ErrTampered},
		"too few": {func(e string, r map[string]any) {
			if e == "signHash" {
				r["signatures"] = []string{}
			}
		}, errs.ErrFormat},
		"oversized": {func(_ string, r map[string]any) { r["padding"] = strings.Repeat("x", 2<<20) }, errs.ErrLimit},
	} {
		server := service(test.change)
		signature, err := sign(server.URL)
		server.Close()
		if !errors.Is(err, test.want) || signature != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEchoedSecretsStayOut(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": r.Header.Get("Authorization"), "error_description": string(body)})
	}))
	defer server.Close()
	_, err := sign(server.URL)
	if err == nil || strings.Contains(err.Error(), "token") || strings.Contains(err.Error(), "Bearer") {
		t.Fatal(err)
	}
}

func TestClientCredentialsNeedHTTPS(t *testing.T) {
	seen := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		seen = true
		io.WriteString(w, `{"access_token":"t"}`)
	}))
	defer server.Close()
	token, err := csc.ClientCredentials(nil, server.URL, "id", "secret")(context.Background(), false)
	if err == nil || token != "" || seen {
		t.Fatal("the client secret went over plain http:", err)
	}
}
