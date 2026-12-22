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
// A reply is used only when it is signed by one of the authority's
// certificates and carries the request's transaction identifier and nonce. An
// issued certificate must hold the requested key, subject and names.
//
// SCEP runs over plain http and its CA certificates arrive unprotected. Set
// Client.Fingerprint to the SHA-256 of the authority's certificate, obtained
// another way: without it the first answer is believed (RFC 8894 4.2 asks for
// the comparison).
//
// # Errors
//
// A status that is not success over HTTP is an *online.Error, which matches
// online.ErrRejected. A refusal of the request is not an error but a
// [Response] with status Failure. An answer that cannot be read matches
// onecrypto.ErrFormat, one that does not prove what it claims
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
	"math/big"
	"net/http"
	"net/url"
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
// AllowPKCS1v15. The methods may be called concurrently.
type Client struct {
	// URL is the authority's address, such as
	// "http://ca.example/scep/pkiclient.exe". It is the caller's choice, so
	// the network guard does not apply to it.
	URL     string
	Fetcher *online.Fetcher
	// CAIdentifier is sent with GetCACert and GetCACaps when the server has
	// several authorities.
	CAIdentifier string
	// Fingerprint, if set, is the SHA-256 of the certificate of the authority.
	// Only that certificate and those it has issued, directly or through
	// further CA certificates, are used.
	Fingerprint []byte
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

// Status is the pkiStatus of a reply.
type Status int

// The statuses.
const (
	Success Status = 0
	Failure Status = 2
	Pending Status = 3
)

// String returns "success", "failure" or "pending".
func (s Status) String() string {
	switch s {
	case Success:
		return "success"
	case Failure:
		return "failure"
	case Pending:
		return "pending"
	}
	return "unknown"
}

// Response is the answer to a request.
type Response struct {
	Status Status
	// FailInfo says why, for Failure: "bad-alg", "bad-message-check",
	// "bad-request", "bad-time" or "bad-cert-id".
	FailInfo string
	// Certificate is the issued or retrieved certificate.
	Certificate *pkix.Certificate
	// Certificates is everything the reply carried.
	Certificates []*pkix.Certificate
	// CRL is the DER revocation list of GetCRL. Its signature and currency are
	// for the caller to check.
	CRL []byte
	// Transaction is what [Client.Poll] takes, set when Pending.
	Transaction *Transaction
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

const maxCertificates = 16

var failNames = map[string]string{"0": "bad-alg", "1": "bad-message-check", "2": "bad-request", "3": "bad-time",
	"4": "bad-cert-id"}

// Enroll makes a 3072-bit RSA key, asks for a certificate for subject
// (written as in RFC 4514) with the challenge password, if not empty, and
// returns both. A pending answer is a [*PendingError]. c.AllowPKCS1v15 must be
// set.
func Enroll(ctx context.Context, c *Client, subject, challenge string) (*pkix.Certificate, crypto.Signer, error) {
	if err := c.keyTransport(); err != nil {
		return nil, nil, err
	}
	name, err := pkix.ParseNameString(subject)
	if err != nil {
		return nil, nil, err
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, nil, err
	}
	t := &pkix.RequestTemplate{Subject: name}
	if challenge != "" {
		var b der.Builder
		b.UTF8String(challenge)
		value, err := b.Bytes()
		if err != nil {
			return nil, nil, enroll.Unsupported("scep: the challenge password is not text")
		}
		t.Attributes = []pkix.Attribute{{Type: oidChallengePassword, Values: [][]byte{value}}}
	}
	csr, err := pkix.CreateRequest(t, key, nil)
	if err != nil {
		return nil, nil, err
	}
	r, err := c.Enroll(ctx, csr.Raw, key)
	switch {
	case err != nil:
		return nil, nil, err
	case r.Status == Pending:
		return nil, nil, &PendingError{r.Transaction}
	case r.Status != Success:
		return nil, nil, &FailureError{r.FailInfo}
	}
	return r.Certificate, key, nil
}

// PendingError is returned by [Enroll] when the authority has not issued yet.
type PendingError struct {
	// Transaction is what [Client.Poll] takes.
	Transaction *Transaction
}

// Error says that the request is pending.
func (e *PendingError) Error() string { return "scep: the request is pending" }

// FailureError is the refusal [Enroll] reports. It matches online.ErrRejected.
type FailureError struct{ FailInfo string }

// Error names the reason.
func (e *FailureError) Error() string { return "scep: the authority refused: " + e.FailInfo }

// Is matches online.ErrRejected.
func (e *FailureError) Is(target error) bool { return target == online.ErrRejected }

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

// CACertificates asks GetCACert and keeps the certificates for later requests.
// With a Fingerprint they are those it vouches for; without one they are
// whatever the server said.
func (c *Client) CACertificates(ctx context.Context) ([]*pkix.Certificate, error) {
	res, err := c.get(ctx, "GetCACert", c.CAIdentifier)
	if err != nil {
		return nil, err
	}
	certs, err := parseCACert(res.Body)
	if err != nil {
		return nil, err
	}
	if c.Fingerprint != nil {
		if certs, err = pinned(certs, c.Fingerprint); err != nil {
			return nil, err
		}
	}
	c.mu.Lock()
	c.ca = certs
	c.mu.Unlock()
	return certs, nil
}

// parseCACert reads the answer to GetCACert: one certificate, or a certs-only
// message (RFC 8894 4.2.1).
func parseCACert(body []byte) ([]*pkix.Certificate, error) {
	if c, err := pkix.ParseCertificate(body); err == nil {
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

// pinned keeps the certificate with the fingerprint and those issued under it.
func pinned(certs []*pkix.Certificate, fingerprint []byte) ([]*pkix.Certificate, error) {
	var out, rest []*pkix.Certificate
	for _, c := range certs {
		sum := sha256.Sum256(c.Raw)
		if bytes.Equal(sum[:], fingerprint) && out == nil {
			out = append(out, c)
		} else {
			rest = append(rest, c)
		}
	}
	if out == nil {
		return nil, enroll.Unverified("scep: no CA certificate has the expected fingerprint")
	}
	for i := 0; i < len(out); i++ {
		issuer := out[i]
		if i > 0 && !isCA(issuer) {
			continue
		}
		remaining := rest[:0]
		for _, c := range rest {
			if _, err := c.VerifySignature(issuer.PublicKey, nil); err == nil && c.Issuer.Match(issuer.Subject) {
				out = append(out, c)
			} else {
				remaining = append(remaining, c)
			}
		}
		rest = remaining
	}
	return out, nil
}

func (c *Client) authority(ctx context.Context) ([]*pkix.Certificate, error) {
	c.mu.Lock()
	ca := c.ca
	c.mu.Unlock()
	if ca != nil {
		return ca, nil
	}
	return c.CACertificates(ctx)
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
		if !ok {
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
	parsed, err := pkix.ParseRequest(csr)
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
	if err := c.keyTransport(); err != nil {
		return nil, err
	}
	ca, err := c.authority(ctx)
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Raw(issuer(ca).Subject.Raw)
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
	if err := c.keyTransport(); err != nil {
		return nil, err
	}
	ca, err := c.authority(ctx)
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Raw(issuer(ca).Subject.Raw)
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
	if err != nil || r.Status != Success {
		return r, err
	}
	if messageType == getCRL {
		if r.CRL == nil {
			return nil, enroll.Malformed("scep: no revocation list in the reply")
		}
		return r, nil
	}
	for _, x := range r.Certificates {
		if x.SerialNumber.Cmp(serial) == 0 {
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

// operation sends one pkiMessage and reads the reply.
func (c *Client) operation(ctx context.Context, messageType string, data []byte, t *Transaction) (*Response, error) {
	if err := c.keyTransport(); err != nil {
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
	to, toKey, err := recipient(ca)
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
