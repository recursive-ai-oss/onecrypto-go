package acme_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"time"

	"recursiveai.org/go/onecrypto/online/acme"
	"recursiveai.org/go/onecrypto/pkix"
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

func ExampleRenew() {
	renew := func(ctx context.Context, cfg *acme.Config, old *acme.Certificate) (*acme.Certificate, error) {
		return acme.Renew(ctx, cfg, old)
	}
	_ = renew // Calling it contacts the certification authority.
	fmt.Println(acme.HTTP01)
	// Output: http-01
}

func ExampleRevoke() {
	revoke := func(ctx context.Context, cfg *acme.Config, cert *acme.Certificate) error {
		return acme.Revoke(ctx, cfg, cert, pkix.ReasonKeyCompromise)
	}
	_ = revoke // Calling it contacts the certification authority.
	fmt.Println(int(pkix.ReasonKeyCompromise))
	// Output: 1
}

// The steps of RFC 8555 one at a time.
func ExampleClient_NewOrder() {
	issue := func(ctx context.Context, c *acme.Client, key crypto.Signer, csr []byte) (acme.Chain, error) {
		if _, err := c.NewAccount(ctx, &acme.AccountOptions{AgreeToTerms: true}); err != nil {
			return nil, err
		}
		order, err := c.NewOrder(ctx, acme.Identifiers("example.org"), "")
		if err != nil {
			return nil, err
		}
		answered, err := c.Authorize(ctx, order, acme.HTTP01, webroot{})
		if err != nil {
			return nil, err
		}
		defer func() {
			for _, a := range answered {
				_ = (webroot{}).CleanUp(ctx, a.Solution)
			}
		}()
		if order, err = c.Finalize(ctx, order, csr); err != nil {
			return nil, err
		}
		publicKey, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			return nil, err
		}
		chain, _, err := c.Download(ctx, order.Certificate,
			acme.Expected{PublicKey: publicKey, Identifiers: order.Identifiers}, false)
		return chain, err
	}
	_ = issue // Calling it contacts the certification authority.
	fmt.Println(acme.DNS01)
	// Output: dns-01
}

func ExampleClient_Obtain() {
	obtain := func(ctx context.Context, c *acme.Client, key crypto.Signer) (*acme.Result, error) {
		return c.Obtain(ctx, &acme.Request{Identifiers: acme.Identifiers("example.org"), Key: key, Solver: webroot{}})
	}
	_ = obtain // Calling it contacts the certification authority.
	fmt.Println(acme.TLSALPN01)
	// Output: tls-alpn-01
}

func ExampleClient_RenewalInfo() {
	due := func(ctx context.Context, c *acme.Client, cert *x509.Certificate) (bool, error) {
		info, err := c.RenewalInfo(ctx, cert)
		if err != nil {
			return false, err
		}
		return time.Now().After(info.Start), nil
	}
	_ = due // Calling it contacts the certification authority.
	_, err := acme.CertificateID(&x509.Certificate{})
	fmt.Println(err != nil)
	// Output: true
}
