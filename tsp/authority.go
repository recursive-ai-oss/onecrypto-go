package tsp

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// Authority is a time-stamping authority. It is safe for concurrent use if its
// Signer and Serial are.
type Authority struct {
	// Certificate must carry a critical extended key usage naming
	// time-stamping alone (RFC 3161 2.3).
	Certificate *x509.Certificate
	// PKIXCertificate is Certificate in the form that also holds keys
	// crypto/x509 cannot; set one of the two.
	PKIXCertificate *pkix.Certificate
	Key             crypto.Signer
	// Chain travels with the authority's certificate when a request asks for
	// certificates.
	Chain []*x509.Certificate
	// PKIXChain is Chain in the other form; set one of them.
	PKIXChain []*pkix.Certificate
	// TSAPolicy is the TSA policy stamped under, required. AcceptedPolicies are
	// others a request may ask for.
	TSAPolicy        asn1.ObjectIdentifier
	AcceptedPolicies []asn1.ObjectIdentifier
	// AcceptedHashes of requests. Nil means SHA-256, SHA-384 and SHA-512.
	AcceptedHashes []crypto.Hash
	// Accuracy, Ordering and IncludeName fill the fields of those names.
	Accuracy    *Accuracy
	Ordering    bool
	IncludeName bool
	// FractionDigits of a second written in the time, at most 6.
	FractionDigits int
	// Serial returns a serial number, positive and never used before. Nil
	// means 128 random bits.
	Serial func() (*big.Int, error)
	// PSS signs RSA with RSASSA-PSS.
	PSS bool
	// Policy judges the key and hash. Nil means policy.Standard.
	Policy *policy.Policy
}

// String does not show the key, so that printing or logging does not leak it.
func (Authority) String() string { return "tsp.Authority" }

// GoString does the same for %#v.
func (v Authority) GoString() string { return v.String() }

// Respond answers one request as at now; zero means the present. The response
// is always one to send, a rejection for a request that cannot be granted.
// The error says, for the host's log, what went wrong on this side.
func (a *Authority) Respond(request []byte, now time.Time) ([]byte, error) {
	info, q, refusal, err := a.info(request, now)
	if refusal != 0 {
		return rejection(refusal), err
	}
	token, err := cms.SignBytes(info, []cms.Signer{a.signer(q, a.Key)}, a.signOptions(q))
	if err != nil {
		return rejection(SystemFailure), err
	}
	return granted(token)
}

// info decides on a request and, when granting, builds the TSTInfo.
func (a *Authority) info(request []byte, now time.Time) (info []byte, q *Request, refusal Failure, err error) {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	q, err = ParseRequest(request, policy.Limits{})
	if err != nil {
		return nil, nil, BadDataFormat, nil
	}
	h := q.Hash()
	accepted := a.AcceptedHashes
	if accepted == nil {
		accepted = []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}
	}
	switch {
	case h == 0 || !slices.Contains(accepted, h) || h == crypto.MD5:
		return nil, q, BadAlg, nil
	case len(q.Digest) != h.Size():
		return nil, q, BadDataFormat, nil
	case q.TSAPolicy != nil && !q.TSAPolicy.Equal(a.TSAPolicy) && !slices.ContainsFunc(a.AcceptedPolicies, q.TSAPolicy.Equal):
		return nil, q, UnacceptedPolicy, nil
	case slices.ContainsFunc(q.Extensions, func(x pkix.Extension) bool { return x.Critical }):
		return nil, q, UnacceptedExtension, nil
	}
	c, err := a.certificate()
	if err != nil {
		return nil, q, SystemFailure, err
	}
	if err := usableAuthority(c); err != nil {
		return nil, q, SystemFailure, err
	}
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return nil, q, TimeNotAvailable, errs.New(errs.ErrPolicy, "tsp: the authority's certificate is not valid now")
	}
	var serial *big.Int
	if a.Serial != nil {
		serial, err = a.Serial()
	} else {
		serial, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err == nil {
			serial.Add(serial, big.NewInt(1))
		}
	}
	// At most 20 octets of content.
	if err != nil || serial == nil || serial.Sign() <= 0 || serial.BitLen() > 159 {
		if err == nil {
			err = errs.New(errs.ErrPolicy, "tsp: the serial number source returned an unusable number")
		}
		return nil, q, SystemFailure, err
	}
	under := a.TSAPolicy
	if q.TSAPolicy != nil {
		under = q.TSAPolicy
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Int64(1)
		b.OID(under)
		// The imprint as received.
		b.Raw(q.imprint)
		b.BigInt(serial)
		b.Primitive(der.ClassUniversal, der.TagGeneralizedTime, []byte(genTime(now, a.FractionDigits)))
		if x := a.Accuracy; x != nil {
			b.Sequence(func(b *der.Builder) {
				if x.Seconds > 0 {
					b.Int64(int64(x.Seconds))
				}
				if x.Millis > 0 {
					b.Primitive(der.ClassContext, 0, unsigned(x.Millis))
				}
				if x.Micros > 0 {
					b.Primitive(der.ClassContext, 1, unsigned(x.Micros))
				}
			})
		}
		if a.Ordering {
			b.Bool(true)
		}
		if q.Nonce != nil {
			b.BigInt(q.Nonce)
		}
		if a.IncludeName {
			b.Explicit(0, func(b *der.Builder) {
				b.Explicit(4, func(b *der.Builder) { b.Raw(c.Subject.Raw) })
			})
		}
	})
	info, err = b.Bytes()
	if err != nil {
		return nil, q, SystemFailure, err
	}
	// Settings out of range, such as an accuracy of 1000 milliseconds, do
	// not leave here.
	if _, err := ParseInfo(info, policy.Limits{}); err != nil {
		return nil, q, SystemFailure, errs.Wrap(errs.ErrFormat, "tsp: the authority's settings give an unreadable TSTInfo", err)
	}
	return info, q, 0, nil
}

// unsigned is the content of a non-negative INTEGER.
func unsigned(n int) []byte {
	b := big.NewInt(int64(n)).Bytes()
	if len(b) == 0 || b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return b
}

func (a *Authority) certificate() (*pkix.Certificate, error) {
	switch {
	case a.Certificate != nil && a.PKIXCertificate != nil:
		return nil, errs.New(errs.ErrFormat, "tsp: set Certificate or PKIXCertificate, not both")
	case a.Certificate != nil:
		return pkix.FromX509(a.Certificate)
	case a.PKIXCertificate != nil && len(a.PKIXCertificate.Raw) > 0:
		return pkix.ParseCertificate(a.PKIXCertificate.Raw, nil)
	}
	return nil, nil
}

func usableAuthority(c *pkix.Certificate) error {
	bad := errs.New(errs.ErrPolicy, "tsp: the certificate is not for time-stamping alone (RFC 3161 2.3)")
	if c == nil {
		return bad
	}
	usages, err := c.Extensions.ExtendedKeyUsage()
	if err != nil || len(usages) != 1 || !usages[0].Equal(oidTimeStamping) {
		return bad
	}
	if x, ok := c.Extension(asn1.ObjectIdentifier{2, 5, 29, 37}); !ok || !x.Critical {
		return bad
	}
	return nil
}

func genTime(t time.Time, digits int) string {
	s := t.Format("20060102150405")
	if digits > 0 {
		f := strings.TrimRight(t.Format(".000000")[1:1+min(digits, 6)], "0")
		if f != "" {
			s += "." + f
		}
	}
	return s + "Z"
}

func (a *Authority) signer(q *Request, key crypto.Signer) cms.Signer {
	s := cms.Signer{Certificate: a.Certificate, PKIXCertificate: a.PKIXCertificate, Key: key, PSS: a.PSS}
	if q.CertReq {
		s.Chain, s.PKIXChain = a.Chain, a.PKIXChain
	}
	return s
}

func (a *Authority) signOptions(q *Request) *cms.SignOptions {
	return &cms.SignOptions{
		ContentType: OIDTSTInfo, NoSigningTime: true, NoCertificates: !q.CertReq, Policy: a.Policy,
	}
}

// rejection is a response with status rejection and one failure bit.
func rejection(f Failure) []byte {
	// A named bit list is written without trailing zero bits (X.690 11.2.2).
	bit := 0
	for f>>bit > 1 {
		bit++
	}
	bits := make([]byte, 1+bit/8+1)
	bits[0] = byte(7 - bit%8)
	bits[1+bit/8] = 0x80 >> (bit % 8)
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.Int64(int64(Rejection))
			b.Primitive(der.ClassUniversal, der.TagBitString, bits)
		})
	})
	out, _ := b.Bytes()
	return out
}

func granted(token []byte) ([]byte, error) {
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) { b.Int64(int64(Granted)) })
		b.Raw(token)
	})
	return b.Bytes()
}

// Counter returns a serial number source that counts up from first. It
// does not survive the process: an authority must never repeat a serial
// number, so start above every number used before. first
// must be positive.
func Counter(first int64) func() (*big.Int, error) {
	var n atomic.Int64
	n.Store(first - 1)
	return func() (*big.Int, error) { return big.NewInt(n.Add(1)), nil }
}

// Prepared is a token waiting for its signature: sign ToSign with the options
// of SignerOpts and pass the signature to Complete. It serialises with
// MarshalBinary and holds no secret.
type Prepared struct {
	state *cms.Prepared
	info  []byte
}

// ToSign returns what a crypto.Signer is given.
func (p *Prepared) ToSign() []byte {
	t := p.state.ToBeSigned()[0]
	if t.Digest == nil {
		return bytes.Clone(t.Data)
	}
	return bytes.Clone(t.Digest)
}

// SignerOpts returns the hash of the signature, 0 for Ed25519 and Ed448. For
// an authority that signs with RSASSA-PSS, pass rsa.PSSOptions with this hash
// and a salt as long as it.
func (p *Prepared) SignerOpts() crypto.SignerOpts { return p.state.ToBeSigned()[0].Hash }

// Prepare is Respond for a key that is elsewhere: it returns either a
// rejection to send as it is, or the state to sign. The authority's Signer is
// not used.
func (a *Authority) Prepare(request []byte, now time.Time) (response []byte, p *Prepared, err error) {
	info, q, refusal, err := a.info(request, now)
	if refusal != 0 {
		return rejection(refusal), nil, err
	}
	state, err := cms.Prepare(bytes.NewReader(info), []cms.Signer{a.signer(q, nil)}, a.signOptions(q))
	if err != nil {
		return rejection(SystemFailure), nil, err
	}
	return nil, &Prepared{state, info}, nil
}

// Complete checks the signature and returns the response.
func (p *Prepared) Complete(signature []byte) ([]byte, error) {
	token, err := p.state.CompleteBytes(p.info, [][]byte{signature})
	if err != nil {
		return nil, err
	}
	return granted(token)
}

// MarshalBinary encodes the state.
func (p *Prepared) MarshalBinary() ([]byte, error) {
	state, err := p.state.MarshalBinary()
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Int64(1)
		b.OctetString(state)
		b.OctetString(p.info)
	})
	return b.Bytes()
}

// ParsePrepared reads a state written by MarshalBinary. Whoever can change a
// state can change what gets signed, so keep it from others. A zero field of
// limits means its default.
func ParsePrepared(data []byte, limits policy.Limits) (*Prepared, error) {
	const what = "prepared state"
	e, err := decode(data, maxResponseSize, limits, what)
	if err != nil {
		return nil, err
	}
	f, err := sequence(e, 3, 3, what)
	if err != nil {
		return nil, err
	}
	if v, err := integer(f[0], what); err != nil || v.Cmp(big.NewInt(1)) != 0 ||
		!f[1].IsUniversal(der.TagOctetString) || !f[2].IsUniversal(der.TagOctetString) {
		return nil, malformed(what)
	}
	state, err1 := f[1].OctetString()
	info, err2 := f[2].OctetString()
	if err1 != nil || err2 != nil {
		return nil, malformed(what)
	}
	prepared, err := cms.ParsePrepared(state, limits)
	if err != nil {
		return nil, err
	}
	p := &Prepared{state: prepared, info: info}
	if _, err := ParseInfo(info, limits); err != nil || len(p.state.ToBeSigned()) != 1 {
		return nil, malformed(what)
	}
	return p, nil
}
