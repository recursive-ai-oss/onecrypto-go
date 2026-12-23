package online

import (
	"context"
	"encoding/asn1"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/pemutil"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

var (
	oidAccessOCSP      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1}
	oidAccessCAIssuers = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 2}
)

const (
	defaultLocations = 4
	maxCertificates  = 32
	maxIssuerBody    = 1 << 20
	maxCRLBody       = 32 << 20
)

// accessLocations lists the URIs of one access method of a certificate.
func accessLocations(cert *pkix.Certificate, method asn1.ObjectIdentifier) ([]string, error) {
	if cert == nil {
		return nil, errs.New(errs.ErrFormat, "online: no certificate")
	}
	list, err := cert.Extensions.AuthorityInfoAccess()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range list {
		if a.Method.Equal(method) && a.Location.Kind == pkix.URIName && !slices.Contains(out, a.Location.Text) {
			out = append(out, a.Location.Text)
		}
	}
	return out, nil
}

// AIA fetches issuer certificates from the caIssuers addresses of the
// authority information access extension (RFC 5280 4.2.2.1). Its URLs are
// always untrusted. The zero value is ready to use.
type AIA struct {
	// Fetcher carries the requests. Nil means one with the default options.
	Fetcher *Fetcher
	// MaxLocations is the most addresses of one certificate tried. Default 4.
	MaxLocations int
}

// FetchedCertificates is what one address gave.
type FetchedCertificates struct {
	URL          string
	Certificates []*pkix.Certificate
	Err          error
}

// Fetch reads the certificates at url: one DER certificate, PEM certificates,
// or a certificates-only CMS SignedData, at most 32 of them and 1 MiB. The
// content type the server names is ignored. Nothing about what is returned is
// checked: they are candidates for path building.
func (a *AIA) Fetch(ctx context.Context, url string) ([]*pkix.Certificate, error) {
	res, err := a.Fetcher.Do(ctx, &Request{URL: url, MaxResponseBytes: maxIssuerBody, Cache: HTTPCache})
	if err != nil {
		return nil, err
	}
	return parseCertificates(res.Body)
}

// FetchIssuers tries each caIssuers address of cert.
func (a *AIA) FetchIssuers(ctx context.Context, cert *pkix.Certificate) ([]FetchedCertificates, error) {
	urls, err := accessLocations(cert, oidAccessCAIssuers)
	if err != nil {
		return nil, err
	}
	n := a.MaxLocations
	if n <= 0 {
		n = defaultLocations
	}
	var out []FetchedCertificates
	for _, u := range urls[:min(len(urls), n)] {
		certs, err := a.Fetch(ctx, u)
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		out = append(out, FetchedCertificates{u, certs, err})
	}
	return out, nil
}

func parseCertificates(data []byte) ([]*pkix.Certificate, error) {
	c, derErr := pkix.ParseCertificate(data, nil)
	if derErr == nil {
		return []*pkix.Certificate{c}, nil
	}
	sd, sdErr := cms.ParseSignedData(data, policy.Limits{MaxCertificates: maxCertificates})
	if sdErr == nil && len(sd.Certificates) > 0 {
		if len(sd.Certificates) > maxCertificates {
			return nil, errTooMany
		}
		return sd.Certificates, nil
	}
	var out []*pkix.Certificate
	for rest := data; ; {
		block, next, err := pemutil.Next(rest)
		if err != nil {
			return nil, err
		}
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, errNoCertificates
		}
		c, err := pkix.ParseCertificate(block.Bytes, nil)
		if err != nil {
			return nil, err
		}
		if out = append(out, c); len(out) > maxCertificates {
			return nil, errTooMany
		}
		rest = next
	}
	switch {
	case len(out) > 0:
		return out, nil
	case sdErr == nil:
		return nil, errNoCertificates
	}
	return nil, derErr
}

var (
	errTooMany        = errs.New(errs.ErrLimit, "online: too many certificates in one answer")
	errNoCertificates = errs.New(errs.ErrFormat, "online: the answer holds no certificates")
)

// Currency says how the dates of a revocation list stand to a time.
type Currency int

// The currencies.
const (
	// Current means the time is within thisUpdate and nextUpdate.
	Current Currency = iota + 1
	// NotYetValid means thisUpdate is later.
	NotYetValid
	// Expired means nextUpdate is earlier.
	Expired
	// NoNextUpdate means the list does not say when it expires.
	NoNextUpdate
)

// String returns "current", "not-yet-valid", "expired" or "no-next-update".
func (c Currency) String() string {
	switch c {
	case Current:
		return "current"
	case NotYetValid:
		return "not-yet-valid"
	case Expired:
		return "expired"
	case NoNextUpdate:
		return "no-next-update"
	}
	return "unknown"
}

func currency(thisUpdate, nextUpdate, at time.Time) Currency {
	switch {
	case thisUpdate.After(at):
		return NotYetValid
	case nextUpdate.IsZero():
		return NoNextUpdate
	case nextUpdate.Before(at):
		return Expired
	}
	return Current
}

// CRL fetches revocation lists (RFC 5280 4.2.1.13, 5.2.6). Its URLs are always
// untrusted. It does not verify what it returns: the signature, the issuer's
// authority and the scope of a list are the validator's to check. The zero
// value is ready to use.
type CRL struct {
	Fetcher *Fetcher
	// Time is the instant currency is judged at. Zero means now.
	Time time.Time
	// MaxLocations is the most addresses tried for one certificate, delta
	// lists included. Default 4.
	MaxLocations int
	// NoDeltas leaves the freshest CRL addresses alone.
	NoDeltas bool
	// UseCache reuses a list for as long as it is current at Time. It is kept
	// before anyone has checked its signature, so a forged one stays until its
	// own dates run out or the cache drops it.
	UseCache bool
}

// FetchedCRL is what one address gave. CRL is nil when Err is set.
type FetchedCRL struct {
	URL      string
	CRL      *pkix.CRL
	Currency Currency
	Err      error
}

func (c *CRL) at() time.Time {
	if c.Time.IsZero() {
		return time.Now()
	}
	return c.Time
}

func parseCRL(data []byte) (*pkix.CRL, error) {
	l, derErr := pkix.ParseCRL(data, nil)
	if derErr == nil {
		return l, nil
	}
	block, rest, err := pemutil.Next(data)
	if err != nil {
		return nil, err
	}
	if block == nil {
		return nil, derErr
	}
	if next, _, err := pemutil.Next(rest); block.Type != "X509 CRL" || next != nil || err != nil {
		return nil, errs.New(errs.ErrFormat, "online: not one PEM revocation list")
	}
	return pkix.ParseCRL(block.Bytes, nil)
}

// Fetch reads one DER or PEM revocation list at url, of at most 32 MiB.
func (c *CRL) Fetch(ctx context.Context, url string) (*FetchedCRL, error) {
	req := &Request{URL: url, MaxResponseBytes: maxCRLBody}
	at := c.at()
	if c.UseCache {
		req.Cache = ContentCache
		req.Reusable = func(body []byte) bool {
			l, err := parseCRL(body)
			return err == nil && currency(l.ThisUpdate, l.NextUpdate, at) == Current
		}
	}
	res, err := c.Fetcher.Do(ctx, req)
	if err != nil {
		return nil, err
	}
	l, err := parseCRL(res.Body)
	if err != nil {
		return nil, err
	}
	return &FetchedCRL{URL: url, CRL: l, Currency: currency(l.ThisUpdate, l.NextUpdate, at)}, nil
}

func pointURIs(points []pkix.DistributionPoint) []string {
	var out []string
	for _, p := range points {
		for _, n := range p.FullName {
			if n.Kind == pkix.URIName {
				out = append(out, n.Text)
			}
		}
	}
	return out
}

// FetchFor fetches the lists cert names: those of its distribution points,
// then the delta lists that it and they name. An address that fails, LDAP ones
// among them, has its error in the result.
func (c *CRL) FetchFor(ctx context.Context, cert *pkix.Certificate) ([]FetchedCRL, error) {
	if cert == nil {
		return nil, errs.New(errs.ErrFormat, "online: no certificate")
	}
	points, err := cert.Extensions.CRLDistributionPoints()
	if err != nil {
		return nil, err
	}
	fresh, err := cert.Extensions.FreshestCRL()
	if err != nil {
		return nil, err
	}
	n := c.MaxLocations
	if n <= 0 {
		n = defaultLocations
	}
	queue := pointURIs(points)
	var deltas []string
	if !c.NoDeltas {
		deltas = pointURIs(fresh)
	}
	seen := map[string]bool{}
	var out []FetchedCRL
	for len(out) < n {
		if len(queue) == 0 {
			queue, deltas = deltas, nil
			if len(queue) == 0 {
				break
			}
		}
		u := queue[0]
		queue = queue[1:]
		if seen[u] {
			continue
		}
		seen[u] = true
		got, err := c.Fetch(ctx, u)
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if err != nil {
			out = append(out, FetchedCRL{URL: u, Err: err})
			continue
		}
		out = append(out, *got)
		if !c.NoDeltas {
			if p, err := got.CRL.Extensions.FreshestCRL(); err == nil {
				deltas = append(deltas, pointURIs(p)...)
			}
		}
	}
	return out, nil
}
