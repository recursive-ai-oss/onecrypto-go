// Package scep gets certificates over the Simple Certificate Enrolment
// Protocol (RFC 8894).
//
// [Enroll] makes an RSA key and gets its certificate in one call. A [Client]
// offers capabilities, CA certificates, enrolment, renewal, polling and the
// retrieval of certificates and revocation lists.
//
// # Algorithms
//
// Messages are signed with SHA-256 and encrypted with AES-128-CBC. Triple DES
// and SHA-1 are never written; they are read only when allowed. The
// authority's and the client's keys must be RSA.
//
// # Key transport
//
// Every PKIOperation message carries its content key to the authority with RSA PKCS #1
// v1.5. It is best avoided: a recipient that lets anyone tell good padding
// from bad can be made to decrypt captured messages (Bleichenbacher's attack),
// and newer protocols use OAEP or key agreement instead. SCEP (RFC 8894) has
// no way to agree on another key transport, and its servers generally expect
// this one, so it has to be asked for: set Client.AllowPKCS1v15. Without it,
// enrolment, renewal, polling and retrieval fail before anything is sent, with
// an error matching onecrypto.ErrPolicy. [Client.Capabilities] and
// [Client.CACertificates] encrypt nothing and work either way.
//
// # What is checked
//
// SCEP runs over plain http and its CA certificates arrive unprotected, so a
// PKIOperation is refused until the authority can be told from anyone else
// (RFC 8894 2.2). Set Client.Fingerprint to the SHA-256 of the CA certificate,
// obtained another way, or set Client.TrustFirstAnswer to believe whatever
// answers first.
//
// With a Fingerprint, requests are encrypted to, and replies are accepted
// from, only these certificates of the answer to GetCACert: the pinned one;
// CA certificates issued under it; registration authority certificates issued
// under it, known by the extended key usage id-kp-cmcRA or Microsoft's
// certificate request agent; and those named in Client.RAFingerprints. Other
// certificates of the same CA, such as those of other devices, are not
// believed. An issued or retrieved certificate must chain to the pinned CA.
// Certificates outside their validity period are not used, with or without a
// Fingerprint. Revocation is not checked.
//
// A reply is used only when it is signed by one of the authority's
// certificates and carries the request's transaction identifier and nonce. An
// issued certificate must hold the requested key, subject and names.
//
// # Errors
//
// A status that is not success over HTTP is an *online.Error, which matches
// online.ErrRejected. A nil error means the certificate or list asked for is
// there. A refusal of the request is a [*StatusError], which matches
// online.ErrRejected too, and a request the authority has not decided yet is a
// [*PendingError]. An answer that cannot be read matches onecrypto.ErrFormat, one that does not prove what it claims
// onecrypto.ErrTampered, a weak algorithm that was not allowed
// onecrypto.ErrPolicy and an exceeded bound onecrypto.ErrLimit.
//
// Some servers, step-ca among them, sign their replies with SHA-1 whatever
// the request used: they need Client.AllowSHA1.
package scep

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/online/internal/enroll"
	"recursiveai.org/go/onecrypto/pkix"
)

// Client speaks to one SCEP authority. Set URL, Fingerprint and
// AllowPKCS1v15. The methods may be called concurrently; the fields must not
// change while one runs.
type Client struct {
	// URL is the authority's address, such as
	// "http://ca.example/scep/pkiclient.exe". It is the caller's choice, so
	// the network guard does not apply to it.
	URL     string
	Fetcher *online.Fetcher
	// CAIdentifier is sent with GetCACert and GetCACaps when the server has
	// several authorities.
	CAIdentifier string
	// Fingerprint is the SHA-256 of the authority's CA certificate. It is
	// applied at every use, also to certificates fetched before it was set. See
	// the package documentation for what it vouches for.
	Fingerprint []byte
	// RAFingerprints are the SHA-256 of registration authority certificates
	// that do not say they are one by their extended key usage. Each is
	// believed as if it did, so take them only from the authority's operator.
	RAFingerprints [][]byte
	// TrustFirstAnswer permits PKIOperation without a Fingerprint: every
	// certificate the server lists is then believed, so anyone on the path can
	// read the challenge password and issue the certificate.
	TrustFirstAnswer bool
	// ForceGet sends PKIOperation with GET although the server takes POST.
	ForceGet bool
	// AllowPKCS1v15 permits requests whose content key is carried with RSA
	// PKCS #1 v1.5, which SCEP servers expect. The zero value refuses every
	// PKIOperation: see the package documentation.
	AllowPKCS1v15 bool
	// AllowSHA1 accepts SHA-1 in replies and in an issued certificate.
	AllowSHA1 bool
	// AllowTripleDES reads replies encrypted with Triple DES.
	AllowTripleDES bool
	// AllowOtherNames accepts a certificate whose subject or alternative
	// names lack some of those asked for. The key is checked all the same.
	AllowOtherNames bool
	// MaxResponseBytes bounds each answer. Zero means 1 MiB.
	MaxResponseBytes int64

	mu   sync.Mutex
	ca   []*pkix.Certificate
	caps *Capabilities
}

// Capabilities is what GetCACaps announced (RFC 8894 3.5.2).
type Capabilities struct {
	AES, DES3, SHA1, SHA256, SHA512         bool
	POSTPKIOperation, Renewal, SCEPStandard bool
	GetNextCACert                           bool
}

// Response is what a request got: a nil error from a [Client] method means
// what was asked for is in it.
type Response struct {
	// Certificate is the issued or retrieved certificate, nil after GetCRL.
	Certificate *pkix.Certificate
	// Certificates is everything the reply carried, none of it validated.
	Certificates []*pkix.Certificate
	// CRL is the DER revocation list of GetCRL. Its signature and currency are
	// for the caller to check.
	CRL []byte
}

// Transaction is a pending enrolment. It holds the key that signs and
// decrypts.
type Transaction struct {
	id      string
	signer  *pkix.Certificate
	key     crypto.Signer
	subject pkix.Name
	want    enroll.Requested
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Transaction) String() string { return "scep.Transaction" }

// GoString does the same for %#v.
func (v Transaction) GoString() string { return v.String() }

// The message types (RFC 8894 3.2.1.2).
const (
	certRep    = "3"
	renewalReq = "17"
	pkcsReq    = "19"
	certPoll   = "20"
	getCert    = "21"
	getCRL     = "22"
)

var (
	oidMessageType    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}
	oidPKIStatus      = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 3}
	oidFailInfo       = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 4}
	oidSenderNonce    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}
	oidRecipientNonce = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 6}
	oidTransactionID  = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}

	oidRSA               = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidAES128CBC         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidChallengePassword = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}
)

const (
	maxCertificates = 16
	// maxRSABits bounds the work of encrypting to a key the server chose.
	maxRSABits = 16384
)

var failNames = map[string]string{"0": "bad-alg", "1": "bad-message-check", "2": "bad-request", "3": "bad-time",
	"4": "bad-cert-id"}

// Enrollment is what [Enroll] got.
type Enrollment struct {
	// Certificate is the issued certificate.
	Certificate *pkix.Certificate
	// Chain is the other certificates of the reply, as sent: none of them is
	// validated.
	Chain []*pkix.Certificate
	// Key is the private key made for the certificate. It is secret.
	Key crypto.Signer `json:"-"`
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Enrollment) String() string { return "scep.Enrollment" }

// GoString does the same for %#v.
func (v Enrollment) GoString() string { return v.String() }

// Enroll makes a 3072-bit RSA key and asks for a certificate for subject
// (written as in RFC 4514) with the challenge password, if not empty. A nil
// error means the certificate is there. A pending request is a
// [*PendingError], which holds the key; a refusal is a [*StatusError].
// c.AllowPKCS1v15 and c.Fingerprint (or c.TrustFirstAnswer) must be set.
func Enroll(ctx context.Context, c *Client, subject, challenge string) (*Enrollment, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	name, err := pkix.ParseNameString(subject)
	if err != nil {
		return nil, err
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	t := &pkix.RequestTemplate{Subject: name}
	if challenge != "" {
		var b der.Builder
		b.UTF8String(challenge)
		value, err := b.Bytes()
		if err != nil {
			return nil, enroll.Unsupported("scep: the challenge password is not text")
		}
		t.Attributes = []pkix.Attribute{{Type: oidChallengePassword, Values: [][]byte{value}}}
	}
	csr, err := pkix.CreateRequest(t, key, nil)
	if err != nil {
		return nil, err
	}
	r, err := c.Enroll(ctx, csr.Raw, key)
	if err != nil {
		var pending *PendingError
		if errors.As(err, &pending) {
			pending.Key = key
		}
		return nil, err
	}
	return &Enrollment{Certificate: r.Certificate, Chain: enroll.Without(r.Certificates, r.Certificate), Key: key}, nil
}

// PendingError reports that the authority has not issued yet. Wait, then call
// [Client.Poll] with Transaction. It holds the private key: handle the error
// value as the secret it carries. Encoding it as JSON leaves the key out.
type PendingError struct {
	// Transaction is what [Client.Poll] takes.
	Transaction *Transaction
	// Key is the private key [Enroll] made, and nil from the methods of Client,
	// whose caller has it. It is secret: keep it until the certificate arrives.
	Key crypto.Signer `json:"-"`
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (PendingError) String() string { return "scep.PendingError" }

// GoString does the same for %#v.
func (v PendingError) GoString() string { return v.String() }

// Error says that the request is pending.
func (e *PendingError) Error() string { return "scep: the request is pending" }

// StatusError is a refusal by the authority. It matches online.ErrRejected.
type StatusError struct {
	// FailInfo is the reason: "bad-alg", "bad-message-check", "bad-request",
	// "bad-time" or "bad-cert-id".
	FailInfo string
}

// Error names the reason.
func (e *StatusError) Error() string { return "scep: the authority refused: " + e.FailInfo }

// Is matches online.ErrRejected.
func (e *StatusError) Is(target error) bool { return target == online.ErrRejected }

func (c *Client) get(ctx context.Context, operation, message string) (*online.Response, error) {
	q := "operation=" + operation
	if message != "" {
		q += "&message=" + url.QueryEscape(message)
	}
	sep := "?"
	if strings.Contains(c.URL, "?") {
		sep = "&"
	}
	return c.do(ctx, &online.Request{URL: c.URL + sep + q})
}

func (c *Client) do(ctx context.Context, r *online.Request) (*online.Response, error) {
	r.Trusted = true
	r.MaxResponseBytes = c.MaxResponseBytes
	if r.MaxResponseBytes <= 0 {
		r.MaxResponseBytes = 1 << 20
	}
	return c.Fetcher.Do(ctx, r)
}

// Capabilities asks GetCACaps. A server without it has none (RFC 8894 3.5.2).
func (c *Client) Capabilities(ctx context.Context) (Capabilities, error) {
	res, err := c.get(ctx, "GetCACaps", c.CAIdentifier)
	var out Capabilities
	if err != nil {
		if res == nil {
			return out, err
		}
	} else {
		out = parseCapabilities(res.Body)
	}
	c.mu.Lock()
	c.caps = &out
	c.mu.Unlock()
	return out, nil
}

func parseCapabilities(body []byte) Capabilities {
	var c Capabilities
	if len(body) > 4096 {
		body = body[:4096]
	}
	for _, line := range strings.Split(string(body), "\n") {
		switch strings.ToUpper(strings.TrimSpace(line)) {
		case "AES":
			c.AES = true
		case "DES3":
			c.DES3 = true
		case "SHA-1":
			c.SHA1 = true
		case "SHA-256":
			c.SHA256 = true
		case "SHA-512":
			c.SHA512 = true
		case "POSTPKIOPERATION":
			c.POSTPKIOperation = true
		case "RENEWAL":
			c.Renewal = true
		case "GETNEXTCACERT":
			c.GetNextCACert = true
		case "SCEPSTANDARD":
			c.SCEPStandard = true
		}
	}
	// RFC 8894 3.5.2: SCEPStandard implies these.
	if c.SCEPStandard {
		c.AES, c.POSTPKIOperation, c.SHA256 = true, true, true
	}
	return c
}

// CACertificates asks GetCACert and keeps the answer for later requests. With
// a Fingerprint it returns the certificates that are believed; without one it
// returns whatever the server said, none of which is to be trusted for being
// listed. A Fingerprint set later applies to the kept answer.
func (c *Client) CACertificates(ctx context.Context) ([]*pkix.Certificate, error) {
	res, err := c.get(ctx, "GetCACert", c.CAIdentifier)
	if err != nil {
		return nil, err
	}
	certs, err := parseCACert(res.Body)
	if err != nil {
		return nil, err
	}
	out := certs
	if c.Fingerprint != nil {
		set, err := c.judge(certs, time.Now())
		if err != nil {
			return nil, err
		}
		out = set.use
	}
	c.mu.Lock()
	c.ca = certs
	c.mu.Unlock()
	return slices.Clone(out), nil
}

// parseCACert reads the answer to GetCACert: one certificate, or a certs-only
// message (RFC 8894 4.2.1).
func parseCACert(body []byte) ([]*pkix.Certificate, error) {
	if c, err := pkix.ParseCertificate(body, nil); err == nil {
		return []*pkix.Certificate{c}, nil
	}
	sd, err := degenerate(body)
	if err != nil {
		return nil, err
	}
	if len(sd.Certificates) == 0 {
		return nil, enroll.Malformed("scep: no CA certificate")
	}
	return sd.Certificates, nil
}

// degenerate reads a SignedData without signers.
func degenerate(data []byte) (*cms.SignedData, error) {
	sd, err := cms.ParseSignedData(data, limits())
	if err != nil {
		return nil, err
	}
	if len(sd.Signers) != 0 {
		return nil, enroll.Malformed("scep: a list of certificates is signed")
	}
	if len(sd.Certificates) > maxCertificates || len(sd.CRLs) > maxCertificates {
		return nil, enroll.Limit("scep: too many certificates")
	}
	return sd, nil
}

func isCA(c *pkix.Certificate) bool {
	b, err := c.Extensions.BasicConstraints()
	return err == nil && b != nil && b.CA
}

// trustSet is what the client believes of one answer to GetCACert.
type trustSet struct {
	// use are the certificates requests may be encrypted to and replies may be
	// signed by.
	use []*pkix.Certificate
	// cas may have issued certificates. It is empty without a Fingerprint.
	cas []*pkix.Certificate
	// refused are the listed certificates that are not believed, and why.
	refused []refusedCertificate
}

type refusedCertificate struct {
	cert *pkix.Certificate
	why  string
}

func valid(c *pkix.Certificate, now time.Time) bool {
	return !now.Before(c.NotBefore) && !now.After(c.NotAfter)
}

func issuedBy(c, ca *pkix.Certificate) bool {
	if !c.Issuer.Match(ca.Subject) {
		return false
	}
	_, err := c.VerifySignature(ca.PublicKey, nil)
	return err == nil
}

func issuedByAny(c *pkix.Certificate, cas []*pkix.Certificate) bool {
	return slices.ContainsFunc(cas, func(ca *pkix.Certificate) bool { return issuedBy(c, ca) })
}

var (
	// id-kp-cmcRA (RFC 6402 2.10).
	oidCMCRA = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 28}
	// Microsoft's certificate request agent, which NDES registration
	// authority certificates carry.
	oidRequestAgent = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 1}
)

func isRA(c *pkix.Certificate) bool {
	usages, err := c.Extensions.ExtendedKeyUsage()
	return err == nil && slices.ContainsFunc(usages, func(u asn1.ObjectIdentifier) bool {
		return u.Equal(oidCMCRA) || u.Equal(oidRequestAgent)
	})
}

func listed(c *pkix.Certificate, fingerprints ...[]byte) bool {
	sum := sha256.Sum256(c.Raw)
	return slices.ContainsFunc(fingerprints, func(f []byte) bool { return bytes.Equal(sum[:], f) })
}

// extend adds to cas the CA certificates of certs that were issued under one
// of them, and returns it with the certificates it did not add.
func extend(cas, certs []*pkix.Certificate, now time.Time) (grown, rest []*pkix.Certificate) {
	grown, rest = slices.Clone(cas), slices.Clone(certs)
	for i := 0; i < len(grown); i++ {
		issuer := grown[i]
		rest = slices.DeleteFunc(rest, func(c *pkix.Certificate) bool {
			if !isCA(c) || !valid(c, now) || !issuedBy(c, issuer) {
				return false
			}
			grown = append(grown, c)
			return true
		})
	}
	return grown, rest
}

// judge applies the client's pins to the listed certificates.
func (c *Client) judge(certs []*pkix.Certificate, now time.Time) (*trustSet, error) {
	set := &trustSet{}
	if c.Fingerprint == nil {
		for _, x := range certs {
			if valid(x, now) {
				set.use = append(set.use, x)
			} else {
				set.refused = append(set.refused, refusedCertificate{cert: x, why: "it is outside its validity period"})
			}
		}
		return set, nil
	}
	at := slices.IndexFunc(certs, func(x *pkix.Certificate) bool { return listed(x, c.Fingerprint) })
	if at < 0 {
		return nil, enroll.Unverified("scep: no CA certificate has the expected fingerprint")
	}
	if !valid(certs[at], now) {
		return nil, enroll.Unverified("scep: the certificate with the expected fingerprint is outside its validity period")
	}
	var rest []*pkix.Certificate
	set.cas, rest = extend(certs[at:at+1], slices.Concat(certs[:at], certs[at+1:]), now)
	set.use = slices.Clone(set.cas)
	for _, x := range rest {
		switch {
		case !valid(x, now):
			set.refused = append(set.refused, refusedCertificate{cert: x, why: "it is outside its validity period"})
		case listed(x, c.RAFingerprints...) || isRA(x) && issuedByAny(x, set.cas):
			set.use = append(set.use, x)
		case issuedByAny(x, set.cas):
			// Only here is pinning suggested: anyone on the path can list a
			// certificate the pinned CA did not issue.
			set.refused = append(set.refused, refusedCertificate{cert: x,
				why: "it has no registration authority extended key usage (only if the authority's " +
					"operator confirms that it is the registration authority's, add its SHA-256 to " +
					"Client.RAFingerprints)"})
		default:
			set.refused = append(set.refused, refusedCertificate{cert: x, why: "the pinned CA did not issue it"})
		}
	}
	return set, nil
}

// issued reports whether x chains to the pinned CA, through the CA
// certificates listed or carried with it.
func (s *trustSet) issued(x *pkix.Certificate, carried []*pkix.Certificate, now time.Time) bool {
	cas, _ := extend(s.cas, carried, now)
	return issuedByAny(x, cas)
}

func describe(c *pkix.Certificate) string {
	return fmt.Sprintf("%q (SHA-256 %x)", enroll.Text(c.Subject.String()), sha256.Sum256(c.Raw))
}

// turnedDown says, for an error, which certificates were not believed and why.
func (s *trustSet) turnedDown() string {
	var out strings.Builder
	for _, r := range s.refused[:min(len(s.refused), 3)] {
		fmt.Fprintf(&out, "; turned down %s: %s", describe(r.cert), r.why)
	}
	return out.String()
}

func (c *Client) authority(ctx context.Context) (*trustSet, error) {
	c.mu.Lock()
	ca := c.ca
	c.mu.Unlock()
	if ca == nil {
		if _, err := c.CACertificates(ctx); err != nil {
			return nil, err
		}
		c.mu.Lock()
		ca = c.ca
		c.mu.Unlock()
	}
	return c.judge(ca, time.Now())
}

// recipient picks the certificate requests are encrypted to: an RA's
// encryption certificate when there is one, else the authority's.
func recipient(certs []*pkix.Certificate) (*pkix.Certificate, *rsa.PublicKey, error) {
	var best *pkix.Certificate
	var bestKey *rsa.PublicKey
	score := 0
	for _, c := range certs {
		key, err := c.PublicKey.Key()
		if err != nil {
			continue
		}
		rk, ok := key.(*rsa.PublicKey)
		if !ok || rk.N.BitLen() > maxRSABits {
			continue
		}
		usage, present, err := c.KeyUsage()
		if err != nil {
			continue
		}
		s := 1
		switch {
		case present && usage&keyEncipherment != 0 && !isCA(c):
			s = 4
		case !present || usage&keyEncipherment != 0:
			s = 3
		case isCA(c):
			s = 2
		}
		if s > score {
			best, bestKey, score = c, rk, s
		}
	}
	if best == nil {
		return nil, nil, enroll.Unsupported("scep: the authority has no RSA certificate")
	}
	return best, bestKey, nil
}

func issuer(certs []*pkix.Certificate) *pkix.Certificate {
	if len(certs) == 0 {
		return &pkix.Certificate{Subject: pkix.Name{Raw: []byte{0x30, 0}}}
	}
	for _, c := range certs {
		if isCA(c) {
			return c
		}
	}
	return certs[0]
}

// selfSigned makes the certificate that signs a first request (RFC 8894 2.3).
func selfSigned(subject pkix.Name, spki pkix.PublicKeyInfo, key crypto.Signer) (*pkix.Certificate, error) {
	if len(subject.RDNs) == 0 {
		var err error
		if subject, err = pkix.ParseNameString("CN=SCEP"); err != nil {
			return nil, err
		}
	}
	usage, err := pkix.KeyUsageExtension(digitalSignature | keyEncipherment)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	return pkix.CreateCertificate(&pkix.CertificateTemplate{Subject: subject, PublicKey: spki,
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(7 * 24 * time.Hour), Extensions: pkix.Extensions{usage}},
		nil, key, nil)
}

// request prepares a PKCSReq or RenewalReq.
func (c *Client) request(csr []byte, key crypto.Signer) (*Transaction, error) {
	want, err := enroll.FromRequest(csr)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, enroll.Unsupported("scep: no key")
	}
	if c.AllowOtherNames {
		want.Subject, want.Names = pkix.Name{}, nil
	}
	parsed, err := pkix.ParseRequest(csr, nil)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(want.PublicKey)
	return &Transaction{id: hex.EncodeToString(sum[:]), key: key, subject: parsed.Subject, want: want}, nil
}

// Enroll sends the DER PKCS #10 request csr (PKCSReq), signed with a
// certificate made for it. key is the private key of the request: RSA, able to
// sign and to decrypt.
func (c *Client) Enroll(ctx context.Context, csr []byte, key crypto.Signer) (*Response, error) {
	t, err := c.request(csr, key)
	if err != nil {
		return nil, err
	}
	spki, err := pkix.NewPublicKeyInfo(key.Public())
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(spki.Raw, t.want.PublicKey) {
		return nil, enroll.Unsupported("scep: the key is not the one the request asks to certify")
	}
	if t.signer, err = selfSigned(t.subject, spki, key); err != nil {
		return nil, err
	}
	return c.operation(ctx, pkcsReq, csr, t)
}

// Renew sends csr signed with the current certificate and its key
// (RenewalReq, RFC 8894 2.3). csr may ask for a new key.
func (c *Client) Renew(ctx context.Context, csr []byte, current *pkix.Certificate, key crypto.Signer) (*Response, error) {
	t, err := c.request(csr, key)
	if err != nil {
		return nil, err
	}
	if current == nil {
		return nil, enroll.Unsupported("scep: no current certificate")
	}
	t.signer = current
	return c.operation(ctx, renewalReq, csr, t)
}

// Poll asks again about a pending request (CertPoll).
func (c *Client) Poll(ctx context.Context, t *Transaction) (*Response, error) {
	if t == nil {
		return nil, enroll.Unsupported("scep: no transaction")
	}
	if err := c.ready(); err != nil {
		return nil, err
	}
	ca, err := c.authority(ctx)
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Raw(issuer(ca.use).Subject.Raw)
		b.Raw(nameDER(t.subject))
	})
	data, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	return c.operation(ctx, certPoll, data, t)
}

func nameDER(n pkix.Name) []byte {
	if n.Raw != nil {
		return n.Raw
	}
	return []byte{0x30, 0}
}

// retrieve is GetCert and GetCRL.
func (c *Client) retrieve(ctx context.Context, messageType string, serial *big.Int, cert *pkix.Certificate, key crypto.Signer) (*Response, error) {
	if serial == nil || cert == nil || key == nil {
		return nil, enroll.Unsupported("scep: a serial number, a certificate and its key are needed")
	}
	if err := c.ready(); err != nil {
		return nil, err
	}
	ca, err := c.authority(ctx)
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Raw(issuer(ca.use).Subject.Raw)
		b.BigInt(serial)
	})
	data, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	random := make([]byte, 16)
	rand.Read(random)
	t := &Transaction{id: hex.EncodeToString(random), signer: cert, key: key}
	r, err := c.operation(ctx, messageType, data, t)
	var pending *PendingError
	if errors.As(err, &pending) {
		// RFC 8894 3.2.1.3: only an enrolment can be polled for.
		return nil, enroll.Malformed("scep: the reply to a retrieval is pending")
	}
	if err != nil {
		return nil, err
	}
	if messageType == getCRL {
		if r.CRL == nil {
			return nil, enroll.Malformed("scep: no revocation list in the reply")
		}
		return r, nil
	}
	for _, x := range r.Certificates {
		if x.SerialNumber.Cmp(serial) == 0 {
			if c.Fingerprint != nil && !ca.issued(x, r.Certificates, time.Now()) {
				return nil, enroll.Unverified("scep: the certificate was not issued under the pinned CA")
			}
			r.Certificate = x
			return r, nil
		}
	}
	return nil, enroll.Unverified("scep: the reply does not hold the certificate asked for")
}

// GetCertificate retrieves the certificate with the serial number, signing the
// request with cert and key.
func (c *Client) GetCertificate(ctx context.Context, serial *big.Int, cert *pkix.Certificate, key crypto.Signer) (*Response, error) {
	return c.retrieve(ctx, getCert, serial, cert, key)
}

// GetCRL retrieves the revocation list that covers the certificate with the
// serial number.
func (c *Client) GetCRL(ctx context.Context, serial *big.Int, cert *pkix.Certificate, key crypto.Signer) (*Response, error) {
	return c.retrieve(ctx, getCRL, serial, cert, key)
}

// keyTransport refuses the one key transport SCEP has unless it was asked for.
// Callers check it before their first exchange.
func (c *Client) keyTransport() error {
	if c.AllowPKCS1v15 {
		return nil
	}
	return enroll.Refused("scep: the request needs RSA PKCS #1 v1.5 key transport; set Client.AllowPKCS1v15 to permit it")
}

// ready refuses a PKIOperation that was not permitted, or whose answer nothing
// would authenticate.
func (c *Client) ready() error {
	if err := c.keyTransport(); err != nil {
		return err
	}
	if c.Fingerprint == nil && !c.TrustFirstAnswer {
		return enroll.Refused("scep: nothing authenticates the authority; set Client.Fingerprint to the SHA-256 of its CA " +
			"certificate, or Client.TrustFirstAnswer to believe the first answer")
	}
	return nil
}

// operation sends one pkiMessage and reads the reply.
func (c *Client) operation(ctx context.Context, messageType string, data []byte, t *Transaction) (*Response, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	ca, err := c.authority(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	caps := c.caps
	c.mu.Unlock()
	if caps == nil {
		got, err := c.Capabilities(ctx)
		if err != nil {
			return nil, err
		}
		caps = &got
	}
	to, toKey, err := recipient(ca.use)
	if len(ca.refused) > 0 {
		// A registration authority that was turned down is the likely reason
		// when what is left cannot take a key, so say so before sending.
		fit := err == nil
		if fit {
			usage, present, uerr := to.KeyUsage()
			fit = uerr == nil && (!present || usage&keyEncipherment != 0)
		}
		if !fit {
			return nil, enroll.Refused("scep: no accepted certificate of the authority can receive the request" + ca.turnedDown())
		}
	}
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 16)
	rand.Read(nonce)
	msg, err := build(messageType, data, t, nonce, to, toKey)
	if err != nil {
		return nil, err
	}
	var res *online.Response
	if caps.POSTPKIOperation && !c.ForceGet {
		sep := "?"
		if strings.Contains(c.URL, "?") {
			sep = "&"
		}
		res, err = c.do(ctx, &online.Request{Method: http.MethodPost, URL: c.URL + sep + "operation=PKIOperation",
			Body: msg, Header: http.Header{"Content-Type": {"application/x-pki-message"}}, MaxRedirects: -1})
	} else {
		res, err = c.get(ctx, "PKIOperation", base64.StdEncoding.EncodeToString(msg))
	}
	if err != nil {
		return nil, err
	}
	return c.reply(res.Body, ca, t, nonce)
}
