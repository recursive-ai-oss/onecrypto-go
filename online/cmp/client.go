package cmp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"net/http"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/online/internal/enroll"
	"recursiveai.org/go/onecrypto/pkix"
)

// Client speaks to one CMP server. Set URL and Protection. A Client may be
// used concurrently.
type Client struct {
	// URL is the server's address. It is the caller's choice, so the network
	// guard does not apply to it. http is allowed: messages protect
	// themselves.
	URL        string
	Fetcher    *online.Fetcher
	Protection Protection
	// Trusted are the certificates that may sign replies, or anchor the path
	// of one that does. A signer that is not itself listed needs the extended
	// key usage id-kp-cmcCA or id-kp-cmcRA. A client that signs needs them;
	// with a shared secret they are used only with AllowSignedReplies.
	Trusted []*pkix.Certificate
	// Recipient is the name of the server or authority. The zero value is the
	// empty name. When set, signed replies must name it as their sender.
	Recipient pkix.Name
	// AllowSignerWithoutRole also accepts replies signed by a certificate with
	// a path to Trusted that has no extended key usage, or anyExtendedKeyUsage.
	// Then every such certificate the authority issues, to any device, can
	// answer for the server: put the server's certificate in Trusted instead
	// where possible.
	AllowSignerWithoutRole bool
	// AllowSignedReplies accepts a reply protected by a signature although the
	// client protects its requests with a shared secret, for a server that
	// answers so. Whoever holds a key that may sign for the server then needs
	// no knowledge of the secret.
	AllowSignedReplies bool
	// AllowOtherSender accepts signed replies whose sender is not Recipient, for a
	// registration authority that answers in its own name.
	AllowOtherSender bool
	// ImplicitConfirm asks the server to do without a confirmation (RFC 9810
	// 5.1.1.1).
	ImplicitConfirm bool
	// MaxPollWait bounds the waiting for a delayed answer. Zero means 5
	// minutes.
	MaxPollWait time.Duration
	// MaxResponseBytes bounds each answer. Zero means 1 MiB.
	MaxResponseBytes int64
	// AllowSHA1 accepts SHA-1 in the server's signatures, key derivation and
	// issued certificate. HMAC-SHA-1 as the MAC itself is always accepted.
	AllowSHA1 bool
	// AllowOtherNames accepts a certificate whose subject or alternative
	// names lack some of those asked for. The key is checked all the same.
	AllowOtherNames bool
}

// Request asks for a certificate in the form of RFC 4211.
type Request struct {
	// Key is the key to be certified. It signs the request, which shows that
	// the client holds it.
	Key        crypto.Signer `json:"-"`
	Subject    pkix.Name
	Extensions pkix.Extensions
	// OldCertificate is the certificate a key update replaces. Nil means the
	// one that protects the message.
	OldCertificate *pkix.Certificate
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Request) String() string { return "cmp.Request" }

// GoString does the same for %#v.
func (v Request) GoString() string { return v.String() }

// Response is what an exchange produced.
type Response struct {
	// Status is Accepted or GrantedWithModifications.
	Status Status
	// Certificate is the issued certificate, nil after a revocation.
	Certificate *pkix.Certificate
	// CACertificates are those the server offered. Being offered gives them no
	// trust.
	CACertificates []*pkix.Certificate
	// Confirmed is true when the certificate was confirmed to the server, or
	// the server waived it.
	Confirmed bool
	// Polls counts the poll requests sent.
	Polls int
}

// Enrollment is what [Enroll] got.
type Enrollment struct {
	// Certificate is the issued certificate.
	Certificate *pkix.Certificate
	// Chain is the CA certificates the server offered, as sent: none of them is
	// validated, and being offered gives them no trust.
	Chain []*pkix.Certificate
	// Key is the private key made for the certificate. It is secret.
	Key crypto.Signer `json:"-"`
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Enrollment) String() string { return "cmp.Enrollment" }

// GoString does the same for %#v.
func (v Enrollment) GoString() string { return v.String() }

// Enroll makes an ECDSA P-256 key and requests an initial certificate for
// subject, written as in RFC 4514. A nil error means the certificate is
// there. A request still pending after c.MaxPollWait is a [*PendingError],
// which holds the key; a refusal is a [*StatusError].
func Enroll(ctx context.Context, c *Client, subject string) (*Enrollment, error) {
	if c == nil {
		return nil, enroll.Unsupported("cmp: no client")
	}
	name, err := pkix.ParseNameString(subject)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	r, err := c.Initialize(ctx, &Request{Key: key, Subject: name})
	if err != nil {
		var pending *PendingError
		if errors.As(err, &pending) {
			pending.Key = key
		}
		return nil, err
	}
	return &Enrollment{Certificate: r.Certificate, Chain: r.CACertificates, Key: key}, nil
}

// Transaction is a request the server has not decided yet, as [Client.Poll]
// takes it. It is good for the Client that made it, or one with the same
// protection.
type Transaction struct {
	id, theirNonce []byte
	sender         pkix.Name
	certReqID      int64
	bodyType       int
	want           enroll.Requested
}

// String shows the name of the type and none of its fields.
func (Transaction) String() string { return "cmp.Transaction" }

// GoString does the same for %#v.
func (v Transaction) GoString() string { return v.String() }

// PendingError reports that the server had not decided within
// Client.MaxPollWait. After RetryAfter, call [Client.Poll] with Transaction.
// It may hold a private key: handle the error value as the secret it carries.
// Encoding it as JSON leaves the key out.
type PendingError struct {
	// Transaction is what [Client.Poll] takes.
	Transaction *Transaction
	// RetryAfter is the wait the server asked for last, zero if it named none.
	RetryAfter time.Duration
	// Key is the private key [Enroll] made, and nil from the methods of Client,
	// whose caller has it. It is secret: keep it until the certificate arrives.
	Key crypto.Signer `json:"-"`
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (PendingError) String() string { return "cmp.PendingError" }

// GoString does the same for %#v.
func (v PendingError) GoString() string { return v.String() }

// Error says that the request is pending.
func (e *PendingError) Error() string { return "cmp: the request is pending" }

// Poll asks again about a pending request (RFC 9810 5.3.22) and ends it as
// the method that sent it would have: with what was asked for, a
// [*StatusError] or another [*PendingError], whose Transaction replaces t.
func (c *Client) Poll(ctx context.Context, t *Transaction) (*Response, error) {
	if c == nil || t == nil {
		return nil, enroll.Unsupported("cmp: no transaction")
	}
	s, err := c.newSession(t.sender)
	if err != nil {
		return nil, err
	}
	s.transaction, s.theirNonce = t.id, t.theirNonce
	reply, err := s.pollRequest(ctx, t.certReqID)
	if err == nil {
		reply, err = s.await(ctx, reply, t.certReqID)
	}
	if t.bodyType == BodyRR {
		return s.revoked(reply, err)
	}
	return s.issued(ctx, reply, err, t.bodyType, t.certReqID, t.want)
}

// Initialize sends an initialization request (ir), the first certificate of
// an end entity.
func (c *Client) Initialize(ctx context.Context, r *Request) (*Response, error) {
	return c.request(ctx, BodyIR, r)
}

// Certify sends a certification request (cr).
func (c *Client) Certify(ctx context.Context, r *Request) (*Response, error) {
	return c.request(ctx, BodyCR, r)
}

// UpdateKey sends a key update request (kur).
func (c *Client) UpdateKey(ctx context.Context, r *Request) (*Response, error) {
	return c.request(ctx, BodyKUR, r)
}

// CertifyRequest sends the DER PKCS #10 request csr (p10cr).
func (c *Client) CertifyRequest(ctx context.Context, csr []byte) (*Response, error) {
	want, err := enroll.FromRequest(csr)
	if err != nil {
		return nil, err
	}
	s, err := c.newSession(want.Subject)
	if err != nil {
		return nil, err
	}
	return s.enroll(ctx, BodyP10CR, csr, want)
}

// Revoke asks for cert to be revoked (rr) with a reason of RFC 5280 5.3.1.
func (c *Client) Revoke(ctx context.Context, cert *pkix.Certificate, reason pkix.RevocationReason) (*Response, error) {
	if cert == nil || cert.SerialNumber == nil {
		return nil, enroll.Unsupported("cmp: no certificate to revoke")
	}
	extension, err := pkix.ReasonCodeExtension(reason)
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Implicit(der.ClassContext, 1, func(b *der.Builder) { b.BigInt(cert.SerialNumber) })
				b.Explicit(3, func(b *der.Builder) { b.Raw(cert.Issuer.Raw) })
			})
			b.Sequence(func(b *der.Builder) { writeExtension(b, extension) })
		})
	})
	body, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	s, err := c.newSession(cert.Subject)
	if err != nil {
		return nil, err
	}
	reply, err := s.exchange(ctx, BodyRR, body, -1)
	return s.revoked(reply, err)
}

// pending completes a PendingError with what ending the transaction needs.
func pending(err error, bodyType int, want enroll.Requested) error {
	var p *PendingError
	if errors.As(err, &p) {
		p.Transaction.bodyType, p.Transaction.want = bodyType, want
	}
	return err
}

// revoked reads the answer to a revocation request.
func (s *session) revoked(reply *Message, err error) (*Response, error) {
	if err != nil {
		return nil, pending(err, BodyRR, enroll.Requested{})
	}
	if reply.BodyType != BodyRP {
		return nil, unexpected(reply)
	}
	status, err := revRep(reply.Body)
	if err != nil {
		return nil, err
	}
	if status.Status != Accepted && status.Status != GrantedWithModifications {
		return nil, status
	}
	return &Response{Status: status.Status, Polls: s.polls}, nil
}

func writeExtension(b *der.Builder, x pkix.Extension) {
	b.Sequence(func(b *der.Builder) {
		b.OID(x.ID)
		if x.Critical {
			b.Bool(true)
		}
		b.OctetString(x.Value)
	})
}

// certTemplate builds CertReqMessages with one request and its proof of
// possession (RFC 4211 3, 4.1).
func certTemplate(r *Request, spki pkix.PublicKeyInfo, old *pkix.Certificate) ([]byte, error) {
	subject := r.Subject.Raw
	if subject == nil {
		name, err := pkix.NewName(r.Subject.RDNs...)
		if err != nil {
			return nil, err
		}
		subject = name.Raw
	}
	key, err := der.Options{}.Decode(spki.Raw)
	if err != nil {
		return nil, err
	}
	var request der.Builder
	request.Sequence(func(b *der.Builder) {
		b.Int64(0) // certReqId
		b.Sequence(func(b *der.Builder) {
			b.Explicit(5, func(b *der.Builder) { b.Raw(subject) })
			b.Constructed(der.ClassContext, 6, func(b *der.Builder) { b.Raw(key.Content) })
			if len(r.Extensions) > 0 {
				b.Constructed(der.ClassContext, 9, func(b *der.Builder) {
					for _, x := range r.Extensions {
						writeExtension(b, x)
					}
				})
			}
		})
		if old != nil {
			b.Sequence(func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.OID(oidOldCertID)
					b.Sequence(func(b *der.Builder) {
						b.Explicit(4, func(b *der.Builder) { b.Raw(old.Issuer.Raw) })
						b.BigInt(old.SerialNumber)
					})
				})
			})
		}
	})
	certReq, err := request.Bytes()
	if err != nil {
		return nil, err
	}
	alg, sig, err := sign(r.Key, certReq)
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.Raw(certReq)
			b.Constructed(der.ClassContext, 1, func(b *der.Builder) {
				writeAlgorithm(b, alg)
				b.BitString(sig)
			})
		})
	})
	return b.Bytes()
}

func writeAlgorithm(b *der.Builder, a pkix.AlgorithmIdentifier) {
	b.Sequence(func(b *der.Builder) {
		b.OID(a.Algorithm)
		if a.Parameters != nil {
			b.Raw(a.Parameters)
		}
	})
}

func (c *Client) request(ctx context.Context, bodyType int, r *Request) (*Response, error) {
	if r == nil || r.Key == nil {
		return nil, enroll.Unsupported("cmp: a request needs a key")
	}
	spki, err := pkix.NewPublicKeyInfo(r.Key.Public())
	if err != nil {
		return nil, err
	}
	names, err := r.Extensions.SubjectAltNames()
	if err != nil {
		return nil, err
	}
	var old *pkix.Certificate
	if bodyType == BodyKUR {
		if old = r.OldCertificate; old == nil {
			old = c.Protection.Certificate
		}
		if old == nil || old.SerialNumber == nil {
			return nil, enroll.Unsupported("cmp: a key update needs the old certificate")
		}
	}
	body, err := certTemplate(r, spki, old)
	if err != nil {
		return nil, err
	}
	s, err := c.newSession(r.Subject)
	if err != nil {
		return nil, err
	}
	return s.enroll(ctx, bodyType, body, enroll.Requested{PublicKey: spki.Raw, Subject: r.Subject, Names: names})
}

// session is one transaction.
type session struct {
	c           *Client
	transaction []byte
	theirNonce  []byte
	sender      pkix.Name
	polls       int
	poll        *enroll.Poll
}

func (c *Client) newSession(subject pkix.Name) (*session, error) {
	p := &c.Protection
	switch {
	case len(p.Secret) > 0:
	case p.Certificate != nil && p.Key != nil:
		if err := signerHolds(p.Key, p.Certificate); err != nil {
			return nil, err
		}
		if len(c.Trusted) == 0 {
			return nil, enroll.Unsupported("cmp: signature protection needs trusted certificates to judge the replies")
		}
		subject = p.Certificate.Subject
	default:
		return nil, enroll.Unsupported("cmp: no protection configured")
	}
	s := &session{c: c, transaction: make([]byte, 16), sender: subject}
	rand.Read(s.transaction)
	return s, nil
}

// message builds and protects one message.
func (s *session) message(bodyType int, body []byte, version int, nonce []byte) ([]byte, error) {
	c, p := s.c, &s.c.Protection
	signing := len(p.Secret) == 0
	var alg pkix.AlgorithmIdentifier
	var senderKID []byte
	var err error
	if signing {
		// The header, which is signed, names the algorithm.
		prepared, err := prepare(p.Key, []byte{0x30, 0}) // any SEQUENCE will do
		if err != nil {
			return nil, err
		}
		alg = prepared.Algorithm()
		senderKID, _ = p.Certificate.SubjectKeyID()
	} else {
		if alg, err = macParameters(p); err != nil {
			return nil, err
		}
		senderKID = p.KeyID
	}
	name := func(n pkix.Name) []byte {
		if n.Raw != nil {
			return n.Raw
		}
		made, err := pkix.NewName(n.RDNs...)
		if err != nil {
			return []byte{0x30, 0}
		}
		return made.Raw
	}
	var h der.Builder
	h.Sequence(func(b *der.Builder) {
		b.Int64(int64(version))
		b.Explicit(4, func(b *der.Builder) { b.Raw(name(s.sender)) })
		b.Explicit(4, func(b *der.Builder) { b.Raw(name(c.Recipient)) })
		b.Explicit(0, func(b *der.Builder) { b.GeneralizedTime(time.Now()) })
		b.Explicit(1, func(b *der.Builder) { writeAlgorithm(b, alg) })
		if len(senderKID) > 0 {
			b.Explicit(2, func(b *der.Builder) { b.OctetString(senderKID) })
		}
		b.Explicit(4, func(b *der.Builder) { b.OctetString(s.transaction) })
		b.Explicit(5, func(b *der.Builder) { b.OctetString(nonce) })
		if s.theirNonce != nil {
			b.Explicit(6, func(b *der.Builder) { b.OctetString(s.theirNonce) })
		}
		if c.ImplicitConfirm && (bodyType == BodyIR || bodyType == BodyCR || bodyType == BodyKUR || bodyType == BodyP10CR) {
			b.Explicit(8, func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.Sequence(func(b *der.Builder) {
						b.OID(oidImplicitConfirm)
						b.Null()
					})
				})
			})
		}
	})
	header, err := h.Bytes()
	if err != nil {
		return nil, err
	}
	var inner der.Builder
	inner.Explicit(uint32(bodyType), func(b *der.Builder) { b.Raw(body) })
	wrapped, err := inner.Bytes()
	if err != nil {
		return nil, err
	}
	data, err := protected(header, wrapped)
	if err != nil {
		return nil, err
	}
	var protection []byte
	if signing {
		var used pkix.AlgorithmIdentifier
		if used, protection, err = sign(p.Key, data); err == nil && !used.Equal(alg) {
			err = enroll.Unsupported("cmp: the key signed with another algorithm the second time")
		}
	} else {
		protection, err = mac(alg, p.Secret, data, true)
	}
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Raw(header)
		b.Raw(wrapped)
		b.Explicit(0, func(b *der.Builder) { b.BitString(protection) })
		if signing {
			b.Explicit(1, func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.Raw(p.Certificate.Raw)
					for _, x := range p.Chain {
						b.Raw(x.Raw)
					}
				})
			})
		}
	})
	return b.Bytes()
}

// send makes one request and checks the reply: its protection, transaction
// identifier and nonce. An error message is returned as its StatusError,
// unless it says to wait.
func (s *session) send(ctx context.Context, bodyType int, body []byte, version int) (*Message, error) {
	nonce := make([]byte, 16)
	rand.Read(nonce)
	msg, err := s.message(bodyType, body, version, nonce)
	if err != nil {
		return nil, err
	}
	limit := s.c.MaxResponseBytes
	if limit <= 0 {
		limit = maxMessage
	}
	res, err := s.c.Fetcher.Do(ctx, &online.Request{Method: http.MethodPost, URL: s.c.URL, Trusted: true, Body: msg,
		Header: http.Header{"Content-Type": {"application/pkixcmp"}}, MaxResponseBytes: limit, MaxRedirects: -1})
	if err != nil {
		return nil, err
	}
	reply, err := Parse(res.Body)
	if err != nil {
		return nil, err
	}
	err = s.c.verify(reply)
	if err == nil && !bytes.Equal(reply.TransactionID, s.transaction) {
		err = enroll.Unverified("cmp: the reply belongs to another transaction")
	}
	if err == nil && !bytes.Equal(reply.RecipientNonce, nonce) {
		err = enroll.Unverified("cmp: the reply does not answer this request")
	}
	if reply.BodyType == BodyError {
		status, perr := errorBody(reply.Body)
		switch {
		case perr != nil && err == nil:
			return nil, perr
		case perr != nil:
			return nil, err
		case err != nil:
			status.Unauthenticated = true
			return nil, status
		case status.Status != Waiting:
			return nil, status
		}
	}
	if err != nil {
		return nil, err
	}
	s.theirNonce = reply.SenderNonce
	return reply, nil
}

// exchange sends a message and polls until its answer is there (RFC 9810
// 5.3.22). certReqID names the request in a poll, -1 for those that have
// none.
func (s *session) exchange(ctx context.Context, bodyType int, body []byte, certReqID int64) (*Message, error) {
	reply, err := s.send(ctx, bodyType, body, 2)
	if err != nil {
		return nil, err
	}
	return s.await(ctx, reply, certReqID)
}

// pollRequest asks whether the answer is there.
func (s *session) pollRequest(ctx context.Context, certReqID int64) (*Message, error) {
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) { b.Int64(certReqID) })
	})
	body, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	s.polls++
	return s.send(ctx, BodyPollReq, body, 2)
}

// await polls until reply is an answer.
func (s *session) await(ctx context.Context, reply *Message, certReqID int64) (*Message, error) {
	var err error
	for err == nil {
		var wait time.Duration
		switch reply.BodyType {
		case BodyPollRep:
			if wait, err = pollRep(reply.Body); err != nil {
				return nil, err
			}
		case BodyError:
		case BodyIP, BodyCP, BodyKUP:
			r, _, err := certRep(reply.Body)
			if err != nil {
				return nil, err
			}
			if r.status.Status != Waiting {
				return reply, nil
			}
		default:
			return reply, nil
		}
		if s.poll == nil {
			total := s.c.MaxPollWait
			if total <= 0 {
				total = 5 * time.Minute
			}
			s.poll = enroll.NewPoll(total)
		}
		// The first poll after a "waiting" status goes out at once.
		if reply.BodyType != BodyPollRep {
			wait = 0
		}
		if err := s.poll.Wait(ctx, wait); errors.Is(err, errs.ErrLimit) {
			return nil, &PendingError{RetryAfter: wait, Transaction: &Transaction{id: s.transaction,
				theirNonce: s.theirNonce, sender: s.sender, certReqID: certReqID}}
		} else if err != nil {
			return nil, err
		}
		reply, err = s.pollRequest(ctx, certReqID)
	}
	return nil, err
}

func unexpected(m *Message) error {
	return enroll.Malformed("cmp: the reply is of an unexpected type, " + strconv.Itoa(m.BodyType))
}

func (s *session) enroll(ctx context.Context, bodyType int, body []byte, want enroll.Requested) (*Response, error) {
	if s.c.AllowOtherNames {
		want.Subject, want.Names = pkix.Name{}, nil
	}
	id := int64(0)
	if bodyType == BodyP10CR {
		id = -1
	}
	reply, err := s.exchange(ctx, bodyType, body, id)
	return s.issued(ctx, reply, err, bodyType, id, want)
}

// issued reads the answer to a certificate request and confirms it.
func (s *session) issued(ctx context.Context, reply *Message, err error, bodyType int, id int64,
	want enroll.Requested) (*Response, error) {
	if err != nil {
		return nil, pending(err, bodyType, want)
	}
	expect := BodyCP
	switch bodyType {
	case BodyIR:
		expect = BodyIP
	case BodyKUR:
		expect = BodyKUP
	}
	if reply.BodyType != expect {
		return nil, unexpected(reply)
	}
	r, ca, err := certRep(reply.Body)
	if err != nil {
		return nil, err
	}
	// RFC 9483 4.1.4: the answer to a p10cr has certReqId -1; some use 0.
	if r.id != id && !(bodyType == BodyP10CR && r.id == 0) {
		return nil, enroll.Unverified("cmp: the answer is to another request")
	}
	if r.status.Status != Accepted && r.status.Status != GrantedWithModifications {
		return nil, r.status
	}
	if r.certificate == nil {
		return nil, malformed("certificate response: granted without a certificate")
	}
	cert, err := pkix.ParseCertificate(r.certificate, nil)
	if err != nil {
		return nil, err
	}
	refused := want.Check(cert)
	if refused == nil {
		refused = enroll.CheckAlgorithm(cert.SignatureAlgorithm, s.c.AllowSHA1)
	}
	implicit := s.c.ImplicitConfirm && reply.ImplicitConfirm
	if !implicit {
		if err := s.confirm(ctx, cert, r.id, refused == nil); err != nil && refused == nil {
			return nil, err
		}
	}
	if refused != nil {
		return nil, refused
	}
	return &Response{Status: r.status.Status, Certificate: cert, CACertificates: ca, Confirmed: true, Polls: s.polls}, nil
}

// certHash is the hash of a certificate for its confirmation (RFC 9810
// 5.3.18): that of its signature. named is set when the hash has to be named
// because the signature algorithm does not imply one.
func certHash(cert *pkix.Certificate) (sum []byte, named bool) {
	alg := cert.SignatureAlgorithm.Algorithm
	is := func(oids ...asn1.ObjectIdentifier) bool {
		for _, id := range oids {
			if alg.Equal(id) {
				return true
			}
		}
		return false
	}
	switch {
	case is(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}):
		h := sha256.Sum256(cert.Raw)
		return h[:], false
	case is(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}):
		h := sha512.Sum384(cert.Raw)
		return h[:], false
	case is(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4},
		asn1.ObjectIdentifier{1, 3, 101, 112}):
		h := sha512.Sum512(cert.Raw)
		return h[:], false
	case is(asn1.ObjectIdentifier{1, 3, 101, 113}):
		// RFC 9481 3.3: SHAKE256 with 64 octets for Ed448.
		return sha3.SumSHAKE256(cert.Raw, 64), false
	}
	h := sha512.Sum512(cert.Raw)
	return h[:], true
}

// confirm sends certConf and expects pkiConf.
func (s *session) confirm(ctx context.Context, cert *pkix.Certificate, id int64, accept bool) error {
	sum, named := certHash(cert)
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.OctetString(sum)
			b.Int64(id)
			if !accept {
				b.Sequence(func(b *der.Builder) { b.Int64(int64(Rejection)) })
			}
			if named {
				b.Explicit(0, func(b *der.Builder) {
					writeAlgorithm(b, pkix.AlgorithmIdentifier{Algorithm: oidSHA512})
				})
			}
		})
	})
	body, err := b.Bytes()
	if err != nil {
		return err
	}
	version := 2
	if named {
		version = 3
	}
	reply, err := s.send(ctx, BodyCertConf, body, version)
	if err == nil && reply.BodyType != BodyPKIConf {
		if reply.BodyType == BodyPollRep || reply.BodyType == BodyError {
			return s.awaitConfirmation(ctx, reply)
		}
		return unexpected(reply)
	}
	return err
}

// awaitConfirmation polls for a delayed pkiConf.
func (s *session) awaitConfirmation(ctx context.Context, reply *Message) error {
	total := s.c.MaxPollWait
	if total <= 0 {
		total = 5 * time.Minute
	}
	poll := enroll.NewPoll(total)
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) { b.Int64(-1) })
	})
	body, err := b.Bytes()
	if err != nil {
		return err
	}
	for {
		var wait time.Duration
		if reply.BodyType == BodyPollRep {
			if wait, err = pollRep(reply.Body); err != nil {
				return err
			}
		}
		if err := poll.Wait(ctx, wait); err != nil {
			return err
		}
		s.polls++
		if reply, err = s.send(ctx, BodyPollReq, body, 2); err != nil {
			return err
		}
		switch reply.BodyType {
		case BodyPKIConf:
			return nil
		case BodyPollRep, BodyError:
		default:
			return unexpected(reply)
		}
	}
}
