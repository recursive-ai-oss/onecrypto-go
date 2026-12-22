package azurekv_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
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
	if _, err := key.Decrypt(nil, ciphertext, sessionKey); !errors.Is(err, errs.ErrFormat) {
		t.Fatal("a session key without a stand-in secret:", err)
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
