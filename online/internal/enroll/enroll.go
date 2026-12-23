// Package enroll holds what the enrollment clients share: the check that an
// issued certificate is the one that was asked for, the refusal of weak
// signatures and the bounds of polling.
package enroll

import (
	"bytes"
	"context"
	"encoding/asn1"
	"net/http"
	"strconv"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
)

// Malformed is an answer that cannot be read.
func Malformed(msg string) error { return errs.New(errs.ErrFormat, msg) }

// Unverified is an answer that does not prove what it claims.
func Unverified(msg string) error { return errs.New(errs.ErrTampered, msg) }

// Unsupported is something the client does not do.
func Unsupported(msg string) error { return errs.New(errs.ErrUnsupported, msg) }

// Refused is something that must be asked for and was not.
func Refused(msg string) error { return errs.New(errs.ErrPolicy, msg) }

// Limit is an exceeded bound.
func Limit(msg string) error { return errs.New(errs.ErrLimit, msg) }

// Text bounds and cleans text from a server before it goes into an error.
func Text(s string) string {
	const max = 300
	if len(s) > max {
		s = s[:max]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r < 0xa0 || r == 0x2028 || r == 0x2029 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

// RetryAfter reads a Retry-After field (RFC 9110 10.2.3), capped at a day. It
// reports whether there was one that could be read.
func RetryAfter(h http.Header, now time.Time) (time.Duration, bool) {
	const day = 24 * time.Hour
	v := h.Get("Retry-After")
	if v == "" {
		return 0, false
	}
	if strings.TrimLeft(v, "0123456789") == "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n > int64(day/time.Second) {
			return day, true
		}
		return time.Duration(n) * time.Second, true
	}
	t, err := http.ParseTime(v)
	if err != nil {
		return 0, false
	}
	return min(max(t.Sub(now), 0), day), true
}

// Without returns certs without the leaf, for the chain of an answer.
func Without(certs []*pkix.Certificate, leaf *pkix.Certificate) []*pkix.Certificate {
	var out []*pkix.Certificate
	for _, c := range certs {
		if !bytes.Equal(c.Raw, leaf.Raw) {
			out = append(out, c)
		}
	}
	return out
}

// Poll bounds the waiting of one polling loop.
type Poll struct {
	deadline time.Time
	left     int
}

// NewPoll allows waiting for at most total, and at most 1000 times.
func NewPoll(total time.Duration) *Poll {
	return &Poll{deadline: time.Now().Add(total), left: 1000}
}

// Wait sleeps for d, at least 10 ms. It fails at once when the wait would end
// after the deadline.
func (p *Poll) Wait(ctx context.Context, d time.Duration) error {
	d = max(d, 10*time.Millisecond)
	p.left--
	if p.left < 0 || d > time.Until(p.deadline) {
		return Limit("the server did not finish within the time allowed for polling")
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

var (
	oidRSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidMD5    = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5}

	md5Algorithms = []asn1.ObjectIdentifier{
		{1, 2, 840, 113549, 1, 1, 2}, // md2WithRSAEncryption
		{1, 2, 840, 113549, 1, 1, 4}, // md5WithRSAEncryption
		{1, 3, 14, 3, 2, 3},
		oidMD5,
	}
	sha1Algorithms = []asn1.ObjectIdentifier{
		{1, 2, 840, 113549, 1, 1, 5}, // sha1WithRSAEncryption
		{1, 2, 840, 10045, 4, 1},     // ecdsa-with-SHA1
		{1, 2, 840, 10040, 4, 3},     // id-dsa-with-sha1
		{1, 3, 14, 3, 2, 29},
		oidSHA1,
	}
)

func oneOf(id asn1.ObjectIdentifier, list []asn1.ObjectIdentifier) bool {
	for _, x := range list {
		if id.Equal(x) {
			return true
		}
	}
	return false
}

// CheckAlgorithm refuses a signature or digest algorithm with MD5 or SHA-1.
// allowSHA1 lets SHA-1 through.
func CheckAlgorithm(a pkix.AlgorithmIdentifier, allowSHA1 bool) error {
	md5 := oneOf(a.Algorithm, md5Algorithms)
	sha1 := oneOf(a.Algorithm, sha1Algorithms)
	if a.Algorithm.Equal(oidRSAPSS) {
		hash, err := pssHash(a.Parameters)
		if err != nil {
			return err
		}
		md5, sha1 = hash.Equal(oidMD5), hash.Equal(oidSHA1)
	}
	switch {
	case md5:
		return errs.New(errs.ErrPolicy, "the server used MD5 or MD2")
	case sha1 && !allowSHA1:
		return errs.New(errs.ErrPolicy, "the server used SHA-1, which was not allowed")
	}
	return nil
}

// pssHash is the hash of RSASSA-PSS parameters: SHA-1 when not named (RFC
// 4055 3.1).
func pssHash(parameters []byte) (asn1.ObjectIdentifier, error) {
	if parameters == nil {
		return oidSHA1, nil
	}
	bad := Malformed("signature parameters")
	e, err := der.Options{}.Decode(parameters)
	if err != nil {
		return nil, bad
	}
	f, err := e.ChildrenMax(4)
	if err != nil {
		return nil, bad
	}
	if len(f) == 0 || !f[0].IsContext(0) {
		return oidSHA1, nil
	}
	h, err := f[0].Explicit()
	if err != nil {
		return nil, bad
	}
	id, err := pkix.ParseAlgorithmIdentifier(h)
	if err != nil {
		return nil, bad
	}
	return id.Algorithm, nil
}

// Requested is what a certificate was asked to carry.
type Requested struct {
	// PublicKey is the SubjectPublicKeyInfo.
	PublicKey []byte
	Subject   pkix.Name
	Names     []pkix.GeneralName
}

// FromRequest takes what a PKCS #10 request asks for.
func FromRequest(csr []byte) (Requested, error) {
	r, err := pkix.ParseRequest(csr, nil)
	if err != nil {
		return Requested{}, err
	}
	names, err := r.Extensions.SubjectAltNames()
	if err != nil {
		return Requested{}, err
	}
	return Requested{PublicKey: r.PublicKey.Raw, Subject: r.Subject, Names: names}, nil
}

// Check reports whether c holds the requested key, every attribute of the
// requested subject and every requested alternative name. A certification
// authority may add to them.
func (r Requested) Check(c *pkix.Certificate) error {
	if !bytes.Equal(c.PublicKey.Raw, r.PublicKey) {
		return Unverified("the certificate does not hold the requested public key")
	}
	for _, rdn := range r.Subject.RDNs {
		for _, want := range rdn {
			if !hasAttribute(c.Subject, want) {
				return Unverified("the certificate lacks part of the requested subject")
			}
		}
	}
	if len(r.Names) == 0 {
		return nil
	}
	got, err := c.Extensions.SubjectAltNames()
	if err != nil {
		return err
	}
	have := make(map[string]bool, len(got))
	for _, g := range got {
		have[nameKey(g)] = true
	}
	for _, w := range r.Names {
		if !have[nameKey(w)] {
			return Unverified("the certificate lacks a requested name")
		}
	}
	return nil
}

func hasAttribute(n pkix.Name, want pkix.AttributeTypeAndValue) bool {
	wantText, wantErr := want.Text()
	for _, rdn := range n.RDNs {
		for _, a := range rdn {
			if !a.Type.Equal(want.Type) {
				continue
			}
			if bytes.Equal(a.Value, want.Value) {
				return true
			}
			if text, err := a.Text(); err == nil && wantErr == nil && text == wantText {
				return true
			}
		}
	}
	return false
}

func nameKey(g pkix.GeneralName) string {
	k := strconv.Itoa(int(g.Kind)) + ":"
	switch g.Kind {
	case pkix.DNSName:
		return k + strings.ToLower(g.Text)
	case pkix.RFC822Name, pkix.URIName:
		return k + g.Text
	case pkix.IPAddress:
		return k + string(g.IP)
	}
	return k + string(g.Raw)
}
