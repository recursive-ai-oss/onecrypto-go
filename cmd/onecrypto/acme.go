package main

// The exchange with an ACME authority that 'fix -acme' needs.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"

	"recursiveai.org/go/onecrypto/inventory"
	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/online/acme"
)

// orderACME obtains one certificate with an account made for it.
func orderACME(ctx context.Context, o *inventory.ACMEOrder) ([]*x509.Certificate, error) {
	account, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	fetcher := online.New(&online.Options{Guard: online.Guard{Permit: authorityAddresses(ctx, o.DirectoryURL)}})
	defer fetcher.CloseIdleConnections()
	client := &acme.Client{DirectoryURL: o.DirectoryURL, Key: account, Fetcher: fetcher}
	options := &acme.AccountOptions{AgreeToTerms: true}
	if o.Email != "" {
		options.Contact = []string{"mailto:" + o.Email}
	}
	if _, err := client.NewAccount(ctx, options); err != nil {
		return nil, err
	}
	solver := &webroot{order: o, remove: map[string]func() error{}}
	result, err := client.Obtain(ctx, &acme.Request{Identifiers: acme.Identifiers(o.Names...), CSR: o.Request,
		Solver: solver})
	var problem *acme.Problem
	if errors.As(err, &problem) {
		switch problem.Code() {
		case "badCSR", "badPublicKey", "badSignatureAlgorithm":
			return nil, fmt.Errorf("%w: %w", inventory.ErrKeyRefused, err)
		}
	}
	if err != nil {
		return nil, err
	}
	return result.Chain, nil
}

// authorityAddresses are those of the directory the user named. An authority
// of one's own often sits on a private network, which the URLs it names could
// otherwise not reach; no other address is opened to them.
func authorityAddresses(ctx context.Context, directory string) []netip.Prefix {
	u, err := url.Parse(directory)
	if err != nil {
		return nil
	}
	// A failure here shows again, and is reported, when the directory is read.
	addresses, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	var out []netip.Prefix
	for _, a := range addresses {
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

// webroot answers http-01 challenges through the order, which writes the files.
type webroot struct {
	order  *inventory.ACMEOrder
	remove map[string]func() error
}

func (w *webroot) Present(_ context.Context, s acme.Solution) error {
	if s.Type != acme.HTTP01 {
		return errors.New("only http-01 challenges are answered")
	}
	remove, err := w.order.Publish(path.Base(s.HTTPPath), s.HTTPBody)
	if err != nil {
		return err
	}
	w.remove[s.KeyAuthorization] = remove
	return nil
}

func (w *webroot) CleanUp(_ context.Context, s acme.Solution) error {
	if remove := w.remove[s.KeyAuthorization]; remove != nil {
		delete(w.remove, s.KeyAuthorization)
		return remove()
	}
	return nil
}
