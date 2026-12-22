package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/online"
)

// authority is an ACME server in memory. Its fields spoil one thing each.
type authority struct {
	t        *testing.T
	key      *ecdsa.PrivateKey
	csr      *x509.CertificateRequest
	posts    int
	badNonce int // answers this many POSTs with badNonce
	chain    func(leaf []byte) []byte
	leafKey  crypto.PublicKey
	names    []string
	certURL  string
	dir      string
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (a *authority) certificate() []byte {
	pub, names := a.csr.PublicKey, a.csr.DNSNames
	if a.leafKey != nil {
		pub = a.leafKey
	}
	if a.names != nil {
		names = a.names
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), DNSNames: names, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour)}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "CA"}, SubjectKeyId: []byte{1}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, a.key)
	if err != nil {
		a.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func (a *authority) RoundTrip(r *http.Request) (*http.Response, error) {
	h := http.Header{"Replay-Nonce": {"n" + strconv.Itoa(a.posts)}}
	reply := func(status int, body []byte) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(body)),
			ContentLength: int64(len(body)), Request: r}, nil
	}
	const base = "https://ca.test/"
	path := strings.TrimPrefix(r.URL.String(), base)
	var payload []byte
	if r.Method == http.MethodPost {
		a.posts++
		var msg flattened
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			a.t.Fatal(err)
		}
		payload, _ = base64.RawURLEncoding.DecodeString(msg.Payload)
		if a.badNonce > 0 {
			a.badNonce--
			return reply(400, []byte(`{"type":"urn:ietf:params:acme:error:badNonce"}`))
		}
	}
	order := func(status string) []byte {
		cert := a.certURL
		if cert == "" {
			cert = base + "cert"
		}
		return []byte(`{"status":"` + status + `","identifiers":[{"type":"dns","value":"a.test"}],"authorizations":["` +
			base + `authz"],"finalize":"` + base + `finalize","certificate":"` + cert + `"}`)
	}
	switch path {
	case "dir":
		if a.dir != "" {
			return reply(200, []byte(a.dir))
		}
		return reply(200, []byte(`{"newNonce":"`+base+`nonce","newAccount":"`+base+`acct","newOrder":"`+base+`order"}`))
	case "nonce":
		return reply(200, nil)
	case "acct":
		h.Set("Location", base+"acct/1")
		return reply(201, []byte(`{"status":"valid"}`))
	case "order":
		h.Set("Location", base+"order/1")
		return reply(201, order("pending"))
	case "authz":
		return reply(200, []byte(`{"status":"valid","identifier":{"type":"dns","value":"a.test"},"challenges":[]}`))
	case "order/1":
		return reply(200, order("ready"))
	case "finalize":
		var v struct{ CSR string }
		json.Unmarshal(payload, &v)
		der, _ := base64.RawURLEncoding.DecodeString(v.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			a.t.Fatal(err)
		}
		a.csr = csr
		return reply(200, order("valid"))
	case "cert":
		leaf := a.certificate()
		if a.chain != nil {
			leaf = a.chain(leaf)
		}
		return reply(200, leaf)
	}
	return reply(404, nil)
}

type noSolver struct{}

func (noSolver) Present(context.Context, Solution) error { return nil }
func (noSolver) CleanUp(context.Context, Solution) error { return nil }

func client(t *testing.T, a *authority) *Client {
	a.t, a.key = t, newKey(t)
	f := online.New(&online.Options{Transport: a, TransportChecksAddresses: true})
	return &Client{DirectoryURL: "https://ca.test/dir", Key: newKey(t), Fetcher: f}
}

func obtain(t *testing.T, a *authority) (*Result, error) {
	c := client(t, a)
	if _, err := c.NewAccount(context.Background(), nil); err != nil {
		return nil, err
	}
	return c.Obtain(context.Background(), &Request{Identifiers: Identifiers("a.test"), Key: newKey(t), Solver: noSolver{}})
}

func TestObtain(t *testing.T) {
	r, err := obtain(t, &authority{badNonce: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Chain) != 1 || r.Chain[0].DNSNames[0] != "a.test" {
		t.Fatal("unexpected chain")
	}
}

func TestObtainRefusals(t *testing.T) {
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})
	for name, c := range map[string]struct {
		a    *authority
		want error
	}{
		"private key in chain": {&authority{chain: func(l []byte) []byte { return append(l, keyBlock...) }}, onecrypto.ErrFormat},
		"text before chain":    {&authority{chain: func(l []byte) []byte { return append([]byte("hello\n"), l...) }}, onecrypto.ErrFormat},
		"empty chain":          {&authority{chain: func([]byte) []byte { return nil }}, onecrypto.ErrFormat},
		"truncated chain":      {&authority{chain: func(l []byte) []byte { return l[:len(l)/2] }}, onecrypto.ErrFormat},
		"long chain":           {&authority{chain: func(l []byte) []byte { return bytes.Repeat(l, 11) }}, onecrypto.ErrLimit},
		"another key":          {&authority{leafKey: newKey(t).Public()}, onecrypto.ErrTampered},
		"another name":         {&authority{names: []string{"b.test"}}, onecrypto.ErrTampered},
		"an extra name":        {&authority{names: []string{"a.test", "b.test"}}, onecrypto.ErrTampered},
		"loopback URL":         {&authority{certURL: "https://127.0.0.1/c"}, onecrypto.ErrPolicy},
		"http URL":             {&authority{certURL: "http://ca.test/cert"}, onecrypto.ErrFormat},
		"nonce forever":        {&authority{badNonce: 100}, online.ErrRejected},
		"http directory":       {&authority{dir: `{"newNonce":"http://ca.test/n","newAccount":"https://ca.test/a","newOrder":"https://ca.test/o"}`}, onecrypto.ErrFormat},
		"empty directory":      {&authority{dir: ` `}, onecrypto.ErrFormat},
		"null directory":       {&authority{dir: `null`}, onecrypto.ErrFormat},
	} {
		if _, err := obtain(t, c.a); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
		if name == "nonce forever" && c.a.posts != 4 {
			t.Errorf("%d attempts, want 4", c.a.posts)
		}
	}
}

func TestSecretsStayOutOfErrors(t *testing.T) {
	secret := []byte("very-secret-mac-key-0123456789ab")
	c := client(t, &authority{badNonce: 100})
	_, err := c.NewAccount(context.Background(), &AccountOptions{ExternalKeyID: "kid", ExternalMACKey: secret})
	if err == nil || strings.Contains(err.Error(), string(secret)) {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestSolveRefusesBadTokens(t *testing.T) {
	c := &Client{Key: newKey(t)}
	a := &Authorization{Identifier: Identifier{"dns", "a.test"}}
	for _, token := range []string{"", "..", "a/b", "a.b", "a=", "a b", strings.Repeat("a", 513)} {
		if _, err := c.Solve(a, &Challenge{Type: HTTP01, Token: token}); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("token %q: got %v", token, err)
		}
	}
}

func FuzzReplies(f *testing.F) {
	for _, s := range []string{
		`{"newNonce":"https://a/n","newAccount":"https://a/a","newOrder":"https://a/o"}`,
		`{"status":"valid","identifiers":[{"type":"dns","value":"a"}],"authorizations":["https://a/z"]}`,
		`{"status":"pending","identifier":{"type":"dns","value":"a"},"challenges":[{"type":"http-01","token":"t"}]}`,
		`{"suggestedWindow":{"start":"2027-01-01T00:00:00Z","end":"2027-01-02T00:00:00Z"}}`,
		"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n",
		`{"status":"valid"}`, `[]`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if d, err := parseDirectory(data); err == nil && !isHTTPS(d.NewNonce) {
			t.Fatal("accepted a directory without https")
		}
		parseAccount(data)
		parseOrder(data)
		parseAuthorization(data)
		parseRenewalInfo(data)
		if chain, err := parseChain(data); err == nil && (len(chain) == 0 || len(chain) > maxChain) {
			t.Fatal("chain limits")
		}
		alternateLinks([]string{string(data)}, "")
	})
}
