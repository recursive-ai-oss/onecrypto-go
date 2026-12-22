package acme_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"

	"recursiveai.org/go/onecrypto/online/acme"
)

// webroot would write the file a web server serves.
type webroot struct{}

func (webroot) Present(_ context.Context, s acme.Solution) error { return nil }
func (webroot) CleanUp(_ context.Context, s acme.Solution) error { return nil }

func ExampleGetCertificate() {
	get := func(ctx context.Context) (*acme.Certificate, error) {
		return acme.GetCertificate(ctx, &acme.Config{
			DirectoryURL: "https://acme-v02.api.letsencrypt.org/directory",
			Names:        []string{"example.org", "www.example.org"},
			Email:        "admin@example.org",
			AgreeToTerms: true,
			Solver:       webroot{},
		})
	}
	_ = get // Calling it contacts the certification authority.
	fmt.Println(len(acme.Identifiers("example.org", "192.0.2.1")))
	// Output: 2
}

func ExampleClient_Solve() {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &acme.Client{Key: key}
	s, err := c.Solve(&acme.Authorization{Identifier: acme.Identifier{Type: "dns", Value: "example.org"}},
		&acme.Challenge{Type: acme.DNS01, Token: "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"})
	if err != nil {
		panic(err)
	}
	fmt.Println(s.DNSName)
	// Output: _acme-challenge.example.org
}
