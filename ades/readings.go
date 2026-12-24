package ades

// This file reads each certificate and piece of revocation data of a call once.

import (
	"crypto/sha256"

	"recursiveai.org/go/onecrypto/pkix"
)

// What reads the encodings.
var (
	parseCertificate = readCertificate
	parseCRL         = func(der []byte) (*pkix.CRL, error) { return pkix.ParseCRL(der, nil) }
	parseOCSP        = func(der []byte) (*pkix.OCSPResponse, error) { return pkix.ParseOCSPResponse(der, nil) }
)

// readings holds what one call has read, by the hash of the encoding. The
// signatures of a document may be many and carry long revocation lists between
// them. It says nothing about which signature holds what: that, and the bounds
// on it, are up to each evidence. What is in it is shared and never changed.
// A nil *readings remembers nothing.
type readings struct {
	certificates map[[sha256.Size]byte]*certificate
	crls         map[[sha256.Size]byte]reading[*pkix.CRL]
	ocsps        map[[sha256.Size]byte]reading[*pkix.OCSPResponse]
	entries      map[listed]reading[pkix.RevokedEntry]
}

type reading[T any] struct {
	value T
	err   error
	found bool
}

// listed is a question to a revocation list about a certificate.
type listed struct {
	list        *pkix.CRL
	certificate *pkix.Certificate
}

// remember returns what m holds under k, and reads it first when it is new.
func remember[K comparable, V any](m *map[K]V, k K, read func() V) V {
	if v, ok := (*m)[k]; ok {
		return v
	}
	if *m == nil {
		*m = map[K]V{}
	}
	v := read()
	(*m)[k] = v
	return v
}

// certificate is nil when the encoding cannot be read.
func (r *readings) certificate(der []byte) *certificate {
	if r == nil {
		return parseCertificate(der)
	}
	return remember(&r.certificates, sha256.Sum256(der), func() *certificate { return parseCertificate(der) })
}

func (r *readings) crl(der []byte) (*pkix.CRL, error) {
	if r == nil {
		return parseCRL(der)
	}
	x := remember(&r.crls, sha256.Sum256(der), func() reading[*pkix.CRL] {
		list, err := parseCRL(der)
		return reading[*pkix.CRL]{value: list, err: err}
	})
	return x.value, x.err
}

func (r *readings) ocsp(der []byte) (*pkix.OCSPResponse, error) {
	if r == nil {
		return parseOCSP(der)
	}
	x := remember(&r.ocsps, sha256.Sum256(der), func() reading[*pkix.OCSPResponse] {
		response, err := parseOCSP(der)
		return reading[*pkix.OCSPResponse]{value: response, err: err}
	})
	return x.value, x.err
}

// lookup is list.Lookup for the certificate, which reads the list from the
// start.
func (r *readings) lookup(list *pkix.CRL, c *pkix.Certificate) (pkix.RevokedEntry, bool) {
	if r == nil {
		return list.Lookup(c.Issuer, c.SerialNumber)
	}
	x := remember(&r.entries, listed{list, c}, func() reading[pkix.RevokedEntry] {
		entry, found := list.Lookup(c.Issuer, c.SerialNumber)
		return reading[pkix.RevokedEntry]{value: entry, found: found}
	})
	return x.value, x.found
}
