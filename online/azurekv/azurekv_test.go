package azurekv_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/online/azurekv"
)

// vault stands for a key vault holding one RSA key, which refuses to decrypt.
func vault() (*httptest.Server, azurekv.Options) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch path.Base(r.URL.Path) {
		case "sign":
			var in struct{ Value string }
			json.NewDecoder(r.Body).Decode(&in)
			digest, _ := base64.RawURLEncoding.DecodeString(in.Value)
			signature, err := rsa.SignPKCS1v15(nil, private, crypto.SHA256, digest)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"value": encode(signature)})
		case "decrypt":
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":{"code":"BadParameter"}}`)
		default:
			json.NewEncoder(w).Encode(map[string]any{"key": map[string]any{
				"kid": "https://ignored/keys/mine/1234", "kty": "RSA", "key_ops": []string{"sign", "decrypt"},
				"n": encode(private.N.Bytes()), "e": encode(big.NewInt(int64(private.E)).Bytes()),
			}})
		}
	}))
	// A real vault needs no Fetcher: its certificate is publicly trusted.
	return server, azurekv.Options{
		Token:   func(context.Context) (string, error) { return "token", nil },
		Fetcher: online.New(&online.Options{Transport: server.Client().Transport}),
	}
}

func Example() {
	server, options := vault()
	defer server.Close()
	key, err := azurekv.Open(context.Background(), server.URL+"/keys/mine", options)
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256([]byte("message"))
	signature, err := key.Sign(nil, digest[:], crypto.SHA256)
	fmt.Println(key.Name(), key.Version(), len(signature), err)
	// Output: mine 1234 256 <nil>
}

func TestDecryptRefused(t *testing.T) {
	server, options := vault()
	defer server.Close()
	ciphertext := make([]byte, 256)
	sessionKey := &rsa.PKCS1v15DecryptOptions{SessionKeyLen: 16}

	key, err := azurekv.Open(context.Background(), server.URL+"/keys/mine", options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.Decrypt(nil, ciphertext, sessionKey); err != rsa.ErrDecryption {
		t.Fatal("a refused ciphertext without a stand-in secret:", err)
	}
	if _, err := key.Decrypt(nil, ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA256}); err != rsa.ErrDecryption {
		t.Fatal(err)
	}

	options.StandInSecret = make([]byte, 32)
	key, err = azurekv.Open(context.Background(), server.URL+"/keys/mine", options)
	if err != nil {
		t.Fatal(err)
	}
	a, errA := key.Decrypt(nil, ciphertext, sessionKey)
	b, errB := key.Decrypt(nil, ciphertext, sessionKey)
	if errA != nil || errB != nil || len(a) != 16 || string(a) != string(b) {
		t.Fatal(a, b, errA, errB)
	}
}

// An honest PKCS #1 v1.5 message opens through cms whether or not the vault key
// has a stand-in secret of its own, and a damaged one looks like any failure.
func TestCMSWithVaultKey(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vault"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	message, err := cms.EncryptBytes([]byte("content"), []cms.Recipient{{Certificate: certificate, PKCS1v15: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	refuse := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if path.Base(r.URL.Path) != "decrypt" {
			json.NewEncoder(w).Encode(map[string]any{"key": map[string]any{"kid": "https://x/keys/mine/1", "kty": "RSA",
				"key_ops": []string{"decrypt"}, "n": encode(private.N.Bytes()), "e": encode(big.NewInt(int64(private.E)).Bytes())}})
			return
		}
		var in struct{ Value string }
		json.NewDecoder(r.Body).Decode(&in)
		ciphertext, _ := base64.RawURLEncoding.DecodeString(in.Value)
		plain, err := rsa.DecryptPKCS1v15(nil, private, ciphertext)
		if err != nil || refuse {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"value": encode(plain)})
	}))
	defer server.Close()
	for _, secret := range [][]byte{nil, make([]byte, 32)} {
		key, err := azurekv.Open(context.Background(), server.URL+"/keys/mine", azurekv.Options{StandInSecret: secret,
			Token:   func(context.Context) (string, error) { return "token", nil },
			Fetcher: online.New(&online.Options{Transport: server.Client().Transport})})
		if err != nil {
			t.Fatal(err)
		}
		recipient := []cms.RecipientKey{{Certificate: certificate, Key: key}}
		refuse = false
		got, _, err := cms.DecryptBytes(message, recipient, &cms.DecryptOptions{AllowUnauthenticated: true})
		if err != nil || string(got) != "content" {
			t.Fatal(secret != nil, err)
		}
		refuse = true
		got, _, err = cms.DecryptBytes(message, recipient, &cms.DecryptOptions{AllowUnauthenticated: true})
		if !errors.Is(err, onecrypto.ErrWrongKey) || got != nil {
			t.Fatal(secret != nil, err)
		}
	}
}

// A vault that was never asked is told apart from one that refused.
func TestUnavailable(t *testing.T) {
	server, options := vault()
	defer server.Close()
	var fail error
	options.Token = func(context.Context) (string, error) { return "token", fail }
	key, err := azurekv.Open(context.Background(), server.URL+"/keys/mine", options)
	if err != nil {
		t.Fatal(err)
	}
	_, err = key.Decrypt(nil, make([]byte, 256), &rsa.OAEPOptions{Hash: crypto.SHA256})
	if errors.Is(err, onecrypto.ErrKeyUnavailable) {
		t.Error("a refusal:", err)
	}
	fail = errors.New("signed out")
	_, err = key.Decrypt(nil, make([]byte, 256), &rsa.OAEPOptions{Hash: crypto.SHA256})
	var e *azurekv.Error
	if !errors.Is(err, onecrypto.ErrKeyUnavailable) || !errors.As(err, &e) || !errors.Is(err, fail) {
		t.Error("no token:", err)
	}
}

// A failure that follows a request is part of it, whatever the caller's own
// error says of itself.
func TestUnavailableAfterARequest(t *testing.T) {
	server, options := vault()
	defer server.Close()
	throttle := false
	serve := server.Config.Handler
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if throttle {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		serve.ServeHTTP(w, r)
	})
	tokens := 0
	fail := fmt.Errorf("token source: %w", onecrypto.ErrKeyUnavailable)
	options.Token = func(context.Context) (string, error) {
		tokens++
		if throttle && tokens > 1 {
			return "", fail
		}
		return "token", nil
	}
	key, err := azurekv.Open(context.Background(), server.URL+"/keys/mine", options)
	if err != nil {
		t.Fatal(err)
	}
	throttle, tokens = true, 0
	_, err = key.Decrypt(nil, make([]byte, 256), &rsa.OAEPOptions{Hash: crypto.SHA256})
	var e *azurekv.Error
	if tokens != 2 || errors.Is(err, onecrypto.ErrKeyUnavailable) || !errors.As(err, &e) || e.Reason != azurekv.Unauthorized {
		t.Error(tokens, err)
	}
}
