package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"

	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/online/internal/enroll"
	"recursiveai.org/go/onecrypto/pkix"
)

// Config is what [GetCertificate] needs.
type Config struct {
	// DirectoryURL is the authority's directory.
	DirectoryURL string
	// Names are host names and IP addresses. A "*." name needs dns-01.
	Names []string
	// Email, if not empty, is the contact of the account.
	Email string
	// AgreeToTerms accepts the authority's terms of service.
	AgreeToTerms bool
	// Challenge is the challenge type, "" meaning http-01.
	Challenge string
	Solver    Solver
	// AccountKey and Key are made (ECDSA P-256) when nil. The key of an
	// existing account finds that account again.
	AccountKey crypto.Signer `json:"-"`
	Key        crypto.Signer `json:"-"`
	Fetcher    *online.Fetcher
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Config) String() string { return "acme.Config" }

// GoString does the same for %#v.
func (v Config) GoString() string { return v.String() }

// Certificate is an issued certificate with its keys. Keep both keys: Key
// serves the certificate, AccountKey renews and revokes it. Both are secret.
type Certificate struct {
	Chain Chain
	// Key is the private key of the certificate.
	Key        crypto.Signer `json:"-"`
	AccountKey crypto.Signer `json:"-"`
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Certificate) String() string { return "acme.Certificate" }

// GoString does the same for %#v.
func (v Certificate) GoString() string { return v.String() }

// GetCertificate makes keys, registers the account, proves control of the
// names through the solver and returns the certificate. The chain is not
// validated against any trust anchor.
func GetCertificate(ctx context.Context, cfg *Config) (*Certificate, error) {
	if cfg == nil {
		return nil, enroll.Unsupported("acme: no configuration")
	}
	return cfg.obtain(ctx, cfg.AccountKey, cfg.Key, nil)
}

// Renew gets a certificate that replaces old, with a new certificate key
// unless cfg.Key is set. The account is that of old.AccountKey.
func Renew(ctx context.Context, cfg *Config, old *Certificate) (*Certificate, error) {
	if cfg == nil || old == nil || len(old.Chain) == 0 {
		return nil, enroll.Unsupported("acme: renewal needs a configuration and the certificate")
	}
	return cfg.obtain(ctx, old.AccountKey, cfg.Key, old)
}

// Revoke revokes cert at the authority of cfg, signed with the certificate's
// own key.
func Revoke(ctx context.Context, cfg *Config, cert *Certificate, reason pkix.RevocationReason) error {
	if cfg == nil || cert == nil || len(cert.Chain) == 0 || cert.Key == nil {
		return enroll.Unsupported("acme: revocation needs a configuration, the certificate and its key")
	}
	c := &Client{DirectoryURL: cfg.DirectoryURL, Fetcher: cfg.Fetcher}
	return c.Revoke(ctx, cert.Chain[0].Raw, reason, cert.Key)
}

func (cfg *Config) obtain(ctx context.Context, account, key crypto.Signer, old *Certificate) (*Certificate, error) {
	var err error
	if account == nil {
		if account, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, err
		}
	}
	if key == nil {
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, err
		}
	}
	c := &Client{DirectoryURL: cfg.DirectoryURL, Key: account, Fetcher: cfg.Fetcher}
	opts := &AccountOptions{AgreeToTerms: cfg.AgreeToTerms}
	if cfg.Email != "" {
		opts.Contact = []string{"mailto:" + cfg.Email}
	}
	if _, err := c.NewAccount(ctx, opts); err != nil {
		return nil, err
	}
	r := &Request{Identifiers: Identifiers(cfg.Names...), Key: key, Challenge: cfg.Challenge, Solver: cfg.Solver}
	if old != nil {
		d, err := c.Discover(ctx)
		if err != nil {
			return nil, err
		}
		if d.RenewalInfo != "" {
			if r.Replaces, err = CertificateID(old.Chain[0]); err != nil {
				return nil, err
			}
		}
	}
	res, err := c.Obtain(ctx, r)
	if err != nil {
		return nil, err
	}
	return &Certificate{Chain: res.Chain, Key: key, AccountKey: account}, nil
}
