// Package est gets certificates over EST, Enrollment over Secure Transport
// (RFC 7030, as clarified by RFC 8951).
//
// [Enroll] makes a key and gets its certificate in one call. A [Client] offers
// the five operations: CA certificates, CSR attributes, enrolment,
// re-enrolment and server-side key generation.
//
// # What is checked
//
// EST replies carry no protection of their own: the TLS connection is what
// identifies the server, so the address must be https. Extra trust anchors and
// a TLS client certificate come from the TLS configuration of the Fetcher. An
// issued certificate must hold the requested key, the requested subject and
// names (see Client.AllowOtherNames), and must not be signed with MD5, or with SHA-1 unless allowed. A key
// the server generated is returned only if it is the certificate's key. No
// certificate chain is validated; in particular the CA certificates are only
// what the server says they are.
//
// # Errors
//
// A status that is not success is an *online.Error, which matches
// online.ErrRejected. An answer that cannot be read matches
// onecrypto.ErrFormat, one that does not prove what it claims
// onecrypto.ErrTampered, and an exceeded bound onecrypto.ErrLimit.
package est

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/online/internal/enroll"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// Client speaks to one EST server. Set URL; every other field has a usable
// zero value. A Client may be used concurrently.
type Client struct {
	// URL is the base address, such as "https://ca.example/.well-known/est",
	// with a label when the server has several authorities. It is the caller's
	// choice, so the network guard does not apply to it.
	URL string
	// Fetcher makes the requests. Nil means a fetcher with the system's trust
	// anchors and no client certificate.
	Fetcher *online.Fetcher
	// Authorization, if set, is sent as the Authorization header of every
	// request. It is a secret.
	Authorization string `json:"-"`
	// AllowInsecureHTTP permits an http URL. Then nothing identifies the
	// server, and Authorization crosses the network in clear: for tests only.
	AllowInsecureHTTP bool
	// MaxCertificates bounds the certificates of one answer. Zero means 100.
	MaxCertificates int
	// MaxResponseBytes bounds each answer. Zero means 1 MiB.
	MaxResponseBytes int64
	// AllowSHA1 accepts an issued certificate signed with SHA-1.
	AllowSHA1 bool
	// AllowOtherNames accepts a certificate whose subject or alternative
	// names lack some of those asked for, for an authority that names its
	// certificates itself. The key is checked all the same.
	AllowOtherNames bool
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Client) String() string { return "est.Client" }

// GoString does the same for %#v.
func (v Client) GoString() string { return v.String() }

// Response is the answer to an enrolment.
type Response struct {
	// Certificate is the issued certificate, nil when Pending.
	Certificate *pkix.Certificate
	// Certificates is everything the answer carried.
	Certificates []*pkix.Certificate
	// Pending means the server took the request and will answer it later
	// (RFC 7030 4.2.3): send the same request again after RetryAfter.
	Pending    bool
	RetryAfter time.Duration
}

// KeyResponse is the answer to a server-side key generation.
type KeyResponse struct {
	Response
	// PrivateKey is the generated key as a DER PKCS #8 PrivateKeyInfo. It is
	// secret.
	PrivateKey []byte `json:"-"`
	// Encrypted says the key arrived in a CMS envelope, in addition to TLS.
	Encrypted bool
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (KeyResponse) String() string { return "est.KeyResponse" }

// GoString does the same for %#v.
func (v KeyResponse) GoString() string { return v.String() }

// Attribute is one entry of the CSR attributes (RFC 7030 4.5, RFC 8951 4): an
// object identifier alone, or with values, each in DER.
type Attribute struct {
	Type   asn1.ObjectIdentifier
	Values [][]byte
}

// PendingError is returned by [Enroll] when the server has not issued yet.
// After RetryAfter, send Request again with [Client.Enroll] (RFC 7030 4.2.3).
// It holds the private key: handle the error value as the secret it carries.
// Encoding it as JSON leaves the key out.
type PendingError struct {
	RetryAfter time.Duration
	// Request is the DER PKCS #10 request that was sent.
	Request []byte
	// Key is the private key [Enroll] made for it. It is secret: keep it, or the
	// certificate that arrives later cannot be used.
	Key crypto.Signer `json:"-"`
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (PendingError) String() string { return "est.PendingError" }

// GoString does the same for %#v.
func (v PendingError) GoString() string { return v.String() }

// Error says that the request is pending.
func (e *PendingError) Error() string { return "est: the server will issue later" }

// Enroll makes an ECDSA P-256 key, asks the server of c for a certificate over
// names for it and returns both.
func Enroll(ctx context.Context, c *Client, names ...string) (*pkix.Certificate, crypto.Signer, error) {
	if c == nil {
		return nil, nil, enroll.Unsupported("est: no client")
	}
	csr, key, err := pkix.NewRequest(names...)
	if err != nil {
		return nil, nil, err
	}
	r, err := c.Enroll(ctx, csr.Raw)
	if err != nil {
		return nil, nil, err
	}
	if r.Pending {
		return nil, nil, &PendingError{RetryAfter: r.RetryAfter, Request: csr.Raw, Key: key}
	}
	return r.Certificate, key, nil
}

func (c *Client) do(ctx context.Context, operation string, csr []byte) (*online.Response, error) {
	if c == nil {
		return nil, enroll.Unsupported("est: no client")
	}
	r := &online.Request{
		URL:              strings.TrimSuffix(c.URL, "/") + "/" + operation,
		Trusted:          true,
		RequireHTTPS:     !c.AllowInsecureHTTP,
		MaxResponseBytes: c.MaxResponseBytes,
		Header:           http.Header{},
	}
	if r.MaxResponseBytes <= 0 {
		r.MaxResponseBytes = 1 << 20
	}
	if c.Authorization != "" {
		r.Header.Set("Authorization", c.Authorization)
	}
	if csr != nil {
		// RFC 8951 3: base64, whatever Content-Transfer-Encoding says.
		r.Method = http.MethodPost
		r.Body = []byte(base64.StdEncoding.EncodeToString(csr))
		r.Header.Set("Content-Type", "application/pkcs10")
		r.Header.Set("Content-Transfer-Encoding", "base64")
		r.MaxRedirects = -1
	}
	return c.Fetcher.Do(ctx, r)
}

func decodeBase64(data []byte) ([]byte, error) {
	clean := make([]byte, 0, len(data))
	for _, b := range data {
		switch b {
		case ' ', '\t', '\r', '\n':
		default:
			clean = append(clean, b)
		}
	}
	out := make([]byte, base64.StdEncoding.DecodedLen(len(clean)))
	n, err := base64.StdEncoding.Decode(out, clean)
	if err != nil {
		return nil, enroll.Malformed("est: the answer is not base64")
	}
	return out[:n], nil
}

// certsOnly reads a base64 certs-only message (RFC 7030 4.1.3, 4.2.3).
func certsOnly(body []byte, max int) ([]*pkix.Certificate, error) {
	data, err := decodeBase64(body)
	if err != nil {
		return nil, err
	}
	if max <= 0 {
		max = 100
	}
	sd, err := cms.ParseSignedData(data, policy.Limits{})
	if err != nil {
		return nil, err
	}
	if len(sd.Signers) != 0 || len(sd.Content) != 0 {
		return nil, enroll.Malformed("est: the answer is not a certs-only message")
	}
	if len(sd.Certificates)+len(sd.OtherCertificates) > max {
		return nil, enroll.Limit("est: the answer holds too many certificates")
	}
	if len(sd.Certificates) == 0 {
		return nil, enroll.Malformed("est: the answer holds no certificate")
	}
	return sd.Certificates, nil
}

// CACertificates reads /cacerts. What it returns is not trusted by being
// returned: compare a root with one obtained another way (RFC 7030 4.1.1).
func (c *Client) CACertificates(ctx context.Context) ([]*pkix.Certificate, error) {
	res, err := c.do(ctx, "cacerts", nil)
	if err != nil {
		return nil, err
	}
	return certsOnly(res.Body, c.MaxCertificates)
}

// CSRAttributes reads /csrattrs, what the server wants a request to hold. A
// server with nothing to say gives an empty list.
func (c *Client) CSRAttributes(ctx context.Context) ([]Attribute, error) {
	res, err := c.do(ctx, "csrattrs", nil)
	var fe *online.Error
	switch {
	case errors.As(err, &fe) && fe.Status == http.StatusNotFound:
		return []Attribute{}, nil
	case err != nil:
		return nil, err
	case res.Status == http.StatusNoContent:
		return []Attribute{}, nil
	}
	return parseAttributes(res.Body)
}

const maxAttributes = 1000

func parseAttributes(body []byte) ([]Attribute, error) {
	data, err := decodeBase64(body)
	if err != nil {
		return nil, err
	}
	bad := enroll.Malformed("est: the CSR attributes cannot be read")
	e, err := der.Options{}.Decode(data)
	if err != nil || !e.IsUniversal(der.TagSequence) {
		return nil, bad
	}
	list, err := e.ChildrenMax(maxAttributes)
	if err != nil {
		return nil, bad
	}
	out := make([]Attribute, 0, len(list))
	for _, item := range list {
		var a Attribute
		if item.IsUniversal(der.TagSequence) {
			f, err := item.ChildrenMax(2)
			if err != nil || len(f) != 2 || !f[1].IsUniversal(der.TagSet) {
				return nil, bad
			}
			values, err := f[1].ChildrenMax(maxAttributes)
			if err != nil {
				return nil, bad
			}
			for _, v := range values {
				a.Values = append(a.Values, v.Raw)
			}
			item = f[0]
		}
		if a.Type, err = item.OID(); err != nil {
			return nil, bad
		}
		out = append(out, a)
	}
	return out, nil
}

// Enroll sends the DER PKCS #10 request csr to /simpleenroll.
func (c *Client) Enroll(ctx context.Context, csr []byte) (*Response, error) {
	return c.enroll(ctx, "simpleenroll", csr)
}

// Reenroll sends csr to /simplereenroll, which renews or rekeys the
// certificate the client authenticates with.
func (c *Client) Reenroll(ctx context.Context, csr []byte) (*Response, error) {
	return c.enroll(ctx, "simplereenroll", csr)
}

// requested is what the answer to csr is held to.
func (c *Client) requested(csr []byte) (enroll.Requested, error) {
	want, err := enroll.FromRequest(csr)
	if err == nil && c != nil && c.AllowOtherNames {
		want.Subject, want.Names = pkix.Name{}, nil
	}
	return want, err
}

func pending(res *online.Response) Response {
	wait, _ := enroll.RetryAfter(res.Header, time.Now())
	return Response{Pending: true, RetryAfter: wait}
}

func (c *Client) enroll(ctx context.Context, operation string, csr []byte) (*Response, error) {
	want, err := c.requested(csr)
	if err != nil {
		return nil, err
	}
	res, err := c.do(ctx, operation, csr)
	if err != nil {
		return nil, err
	}
	if res.Status == http.StatusAccepted {
		r := pending(res)
		return &r, nil
	}
	certs, err := certsOnly(res.Body, c.MaxCertificates)
	if err != nil {
		return nil, err
	}
	var found error
	for _, cert := range certs {
		if found = want.Check(cert); found == nil {
			if err := enroll.CheckAlgorithm(cert.SignatureAlgorithm, c.AllowSHA1); err != nil {
				return nil, err
			}
			return &Response{Certificate: cert, Certificates: certs}, nil
		}
	}
	return nil, found
}

// ServerKeyGen asks /serverkeygen for a key and its certificate (RFC 7030
// 4.4). csr carries the subject and names wanted; its key only signs the
// request and is not certified.
//
// The generated key must be of the algorithm of the key in csr, and not
// smaller: an RSA modulus or elliptic curve at least as large, and for other
// algorithms the same parameter set.
//
// With a nil decrypt the key is protected by TLS alone. To have it encrypted
// as well, say so in the attributes of csr (RFC 7030 4.4.1) and give the key
// that opens the envelope; an answer that is not encrypted is then refused.
// The signature a server may put inside the envelope is checked for soundness
// only: it does not say who signed.
func (c *Client) ServerKeyGen(ctx context.Context, csr []byte, decrypt *cms.RecipientKey) (*KeyResponse, error) {
	want, err := c.requested(csr)
	if err != nil {
		return nil, err
	}
	res, err := c.do(ctx, "serverkeygen", csr)
	if err != nil {
		return nil, err
	}
	if res.Status == http.StatusAccepted {
		return &KeyResponse{Response: pending(res)}, nil
	}
	max := c.MaxCertificates
	parts, err := parseKeyReply(res.Header.Get("Content-Type"), res.Body)
	if err != nil {
		return nil, err
	}
	certs, err := certsOnly(parts.certificates, max)
	if err != nil {
		return nil, err
	}
	key, err := decodeBase64(parts.key)
	if err != nil {
		return nil, err
	}
	switch {
	case parts.encrypted && decrypt == nil:
		return nil, enroll.Unsupported("est: the key is encrypted and no decryption key was given")
	case !parts.encrypted && decrypt != nil:
		return nil, enroll.Unverified("est: the key was asked for encrypted and came without encryption")
	case parts.encrypted:
		if key, err = openKey(key, *decrypt); err != nil {
			return nil, err
		}
	}
	public, err := publicOf(key)
	if err != nil {
		return nil, err
	}
	if err := asAsked(want.PublicKey, public); err != nil {
		return nil, err
	}
	var found error
	for _, cert := range certs {
		certKey, err := cert.PublicKey.Key()
		if err != nil {
			return nil, err
		}
		spki, err := pkcs8.MarshalPublicKey(certKey)
		if err != nil {
			return nil, err
		}
		if string(spki) != string(public) {
			found = enroll.Unverified("est: the private key does not belong to the certificate")
			continue
		}
		want.PublicKey = cert.PublicKey.Raw
		if found = want.Check(cert); found != nil {
			continue
		}
		if err := enroll.CheckAlgorithm(cert.SignatureAlgorithm, c.AllowSHA1); err != nil {
			return nil, err
		}
		return &KeyResponse{Response: Response{Certificate: cert, Certificates: certs},
			PrivateKey: key, Encrypted: parts.encrypted}, nil
	}
	return nil, found
}

var oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}

// asAsked checks a generated key against the one in the request, both
// SubjectPublicKeyInfo: the same algorithm and at least the same size.
func asAsked(asked, got []byte) error {
	a, err := pkix.ParsePublicKeyInfo(asked)
	if err != nil {
		return err
	}
	g, err := pkix.ParsePublicKeyInfo(got)
	if err != nil {
		return err
	}
	refused := enroll.Unverified("est: the generated key is of another type or smaller than the request asked for")
	if !a.Algorithm.Algorithm.Equal(g.Algorithm.Algorithm) {
		return refused
	}
	aKey, err := a.Key()
	if err != nil {
		return err
	}
	gKey, err := g.Key()
	if err != nil {
		return err
	}
	switch k := aKey.(type) {
	case *rsa.PublicKey:
		if other, ok := gKey.(*rsa.PublicKey); !ok || other.N.BitLen() < k.N.BitLen() {
			return refused
		}
	case *ecdsa.PublicKey:
		if other, ok := gKey.(*ecdsa.PublicKey); !ok || other.Curve.Params().BitSize < k.Curve.Params().BitSize {
			return refused
		}
	default:
		// Parameters, where there are any, name the size.
		if a.Algorithm.Algorithm.Equal(oidECPublicKey) && !bytes.Equal(a.Algorithm.Parameters, g.Algorithm.Parameters) {
			return refused
		}
	}
	return nil
}

// publicOf returns the SubjectPublicKeyInfo of a PKCS #8 key.
func publicOf(key []byte) ([]byte, error) {
	k, err := pkcs8.ParsePrivateKey(key)
	if err != nil {
		return nil, err
	}
	p, ok := k.(interface{ Public() crypto.PublicKey })
	if !ok {
		return nil, enroll.Unsupported("est: the generated key is of a type that cannot be checked")
	}
	return pkcs8.MarshalPublicKey(p.Public())
}

type keyReply struct {
	key, certificates []byte
	encrypted         bool
}

// parseKeyReply reads the multipart answer of RFC 7030 4.4.2: a private key
// part and a certs-only part.
func parseKeyReply(contentType string, body []byte) (*keyReply, error) {
	bad := enroll.Malformed("est: the answer is not a key and a certificate")
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil || media != "multipart/mixed" || params["boundary"] == "" {
		return nil, bad
	}
	r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	out := &keyReply{}
	for range 2 {
		part, err := r.NextRawPart()
		if err != nil {
			return nil, bad
		}
		data, err := io.ReadAll(part)
		if err != nil {
			return nil, bad
		}
		kind, p, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if err != nil {
			return nil, bad
		}
		generated := kind == "application/pkcs7-mime" && strings.EqualFold(p["smime-type"], "server-generated-key")
		switch {
		case (kind == "application/pkcs8" || generated) && out.key == nil:
			out.key, out.encrypted = data, generated
		case kind == "application/pkcs7-mime" && !generated && out.certificates == nil:
			out.certificates = data
		default:
			return nil, bad
		}
	}
	if _, err := r.NextRawPart(); err != io.EOF || out.key == nil || out.certificates == nil {
		return nil, bad
	}
	return out, nil
}

// openKey opens the envelope of a generated key, which holds the
// PrivateKeyInfo itself or a SignedData around it (RFC 7030 4.4.2).
func openKey(envelope []byte, with cms.RecipientKey) ([]byte, error) {
	plain, _, err := cms.DecryptBytes(envelope, []cms.RecipientKey{with}, &cms.DecryptOptions{AllowUnauthenticated: true})
	if err != nil {
		return nil, err
	}
	if _, err := pkcs8.Parse(plain); err == nil {
		return plain, nil
	}
	message := plain
	if _, err := cms.ParseSignedData(message, policy.Limits{}); err != nil {
		// Enveloped content of type signedData is the SignedData alone.
		var b der.Builder
		b.Sequence(func(b *der.Builder) {
			b.OID(cms.OIDSignedData)
			b.Explicit(0, func(b *der.Builder) { b.Raw(plain) })
		})
		if message, err = b.Bytes(); err != nil {
			return nil, enroll.Malformed("est: the signed key cannot be read")
		}
	}
	content, result, err := cms.VerifyBytes(message, &cms.VerifyOptions{SignatureOnly: true})
	if err != nil {
		return nil, err
	}
	if !result.ContentType.Equal(oidKeyPackage) {
		return content, nil
	}
	// RFC 5958 2: an AsymmetricKeyPackage is a SEQUENCE of keys.
	e, err := der.Options{}.Decode(content)
	if err == nil && e.IsUniversal(der.TagSequence) {
		if keys, err := e.ChildrenMax(1); err == nil && len(keys) == 1 {
			return keys[0].Raw, nil
		}
	}
	return nil, enroll.Malformed("est: the key package does not hold one key")
}

// id-ct-KP-aKeyPackage (RFC 5958 2).
var oidKeyPackage = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 2, 1, 2, 78, 5}
