// Package tsp handles time-stamps (RFC 3161, RFC 5816): requests, responses
// and tokens, their verification, and a time-stamping authority over the
// caller's key. It opens no connection; moving the octets is the caller's.
package tsp

import (
	"bytes"
	"crypto"
	_ "crypto/md5" // Old time-stamps are read with the digest they used.
	"crypto/rand"
	_ "crypto/sha1" // Likewise.
	_ "crypto/sha256"
	_ "crypto/sha3"
	_ "crypto/sha512"
	"encoding/asn1"
	"math/big"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

var (
	// OIDTSTInfo is the content type of a time-stamp token (RFC 3161 2.4.2).
	OIDTSTInfo = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}

	oidTimeStamping = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
	oidSignedData   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
)

// Parsing limits.
const (
	maxRequestSize  = 64 << 10
	maxResponseSize = 1 << 20
	maxNonce        = 64
	maxImprint      = 128
)

var decoding = der.Options{MaxDepth: 32, MaxElements: 4096}

var hashes = []struct {
	hash crypto.Hash
	oid  asn1.ObjectIdentifier
}{
	{crypto.SHA256, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}},
	{crypto.SHA224, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}},
	{crypto.SHA384, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}},
	{crypto.SHA512, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}},
	{crypto.SHA3_256, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 8}},
	{crypto.SHA3_384, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 9}},
	{crypto.SHA3_512, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 10}},
	{crypto.SHA1, asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}},
	{crypto.MD5, asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5}},
}

func hashOf(a pkix.AlgorithmIdentifier) crypto.Hash {
	for _, h := range hashes {
		if h.oid.Equal(a.Algorithm) && a.HasNullOrNoParameters() {
			return h.hash
		}
	}
	return 0
}

func oidOfHash(h crypto.Hash) (asn1.ObjectIdentifier, bool) {
	for _, x := range hashes {
		if x.hash == h {
			return x.oid, true
		}
	}
	return nil, false
}

func malformed(what string) error { return errs.New(errs.ErrFormat, "tsp: malformed "+what) }

// decode reads one element, a private copy of which the result aliases.
func decode(data []byte, max int, limits policy.Limits, what string) (der.Element, error) {
	if limits.MaxMessageOverhead > 0 {
		max = limits.MaxMessageOverhead
	}
	opts := decoding
	if limits.MaxDepth > 0 {
		opts.MaxDepth = limits.MaxDepth
	}
	if limits.MaxElements > 0 {
		opts.MaxElements = limits.MaxElements
	}
	if len(data) > max {
		return der.Element{}, errs.New(errs.ErrLimit, "tsp: "+what+" too large")
	}
	e, err := opts.Decode(bytes.Clone(data))
	if err != nil {
		return der.Element{}, errs.Wrap(errs.ErrFormat, "tsp: malformed "+what, err)
	}
	return e, nil
}

func sequence(e der.Element, min, max int, what string) ([]der.Element, error) {
	if !e.IsUniversal(der.TagSequence) {
		return nil, malformed(what)
	}
	f, err := e.Children()
	if err != nil || len(f) < min || len(f) > max {
		return nil, malformed(what)
	}
	return f, nil
}

func integer(e der.Element, what string) (*big.Int, error) {
	if !e.IsUniversal(der.TagInteger) || len(e.Content) > maxNonce+1 {
		return nil, malformed(what)
	}
	n, err := e.BigInt()
	if err != nil {
		return nil, malformed(what)
	}
	return n, nil
}

// Request is a TimeStampReq (RFC 3161 2.4.1).
type Request struct {
	// Raw is the received or written encoding.
	Raw           []byte
	HashAlgorithm pkix.AlgorithmIdentifier
	Digest        []byte
	// TSAPolicy and Nonce are nil when absent.
	TSAPolicy  asn1.ObjectIdentifier
	Nonce      *big.Int
	CertReq    bool
	Extensions pkix.Extensions

	imprint []byte
}

// Hash returns the hash of the imprint, or 0 for one this module does not
// know.
func (r *Request) Hash() crypto.Hash { return hashOf(r.HashAlgorithm) }

// RequestOptions adjusts a request. The zero value asks for the authority's
// certificate and sends a random nonce.
type RequestOptions struct {
	TSAPolicy asn1.ObjectIdentifier
	// Nonce replaces the random nonce; NoNonce sends none, after which a
	// replayed token cannot be told from a fresh one.
	Nonce          *big.Int
	NoNonce        bool
	NoCertificates bool
}

// NewRequest asks for a time-stamp of the data that h hashes to digest: SHA-2
// or SHA-3. SHA-1 and MD5 are refused.
func NewRequest(h crypto.Hash, digest []byte, o *RequestOptions) (*Request, error) {
	var opts RequestOptions
	if o != nil {
		opts = *o
	}
	oid, ok := oidOfHash(h)
	if !ok {
		return nil, errs.New(errs.ErrUnsupported, "tsp: hash not supported")
	}
	if h == crypto.SHA1 || h == crypto.MD5 {
		return nil, errs.New(errs.ErrPolicy, "tsp: the hash is not used for new time-stamps")
	}
	if len(digest) != h.Size() {
		return nil, malformed("digest: wrong length for the hash")
	}
	nonce := opts.Nonce
	if nonce == nil && !opts.NoNonce {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		nonce = new(big.Int).SetBytes(b[:])
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Int64(1)
		b.Sequence(func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.OID(oid)
				b.Null()
			})
			b.OctetString(digest)
		})
		if opts.TSAPolicy != nil {
			b.OID(opts.TSAPolicy)
		}
		if nonce != nil {
			b.BigInt(nonce)
		}
		if !opts.NoCertificates {
			b.Bool(true)
		}
	})
	raw, err := b.Bytes()
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "tsp: request", err)
	}
	return ParseRequest(raw, policy.Limits{})
}

func imprintOf(e der.Element) (pkix.AlgorithmIdentifier, []byte, error) {
	f, err := sequence(e, 2, 2, "message imprint")
	if err != nil {
		return pkix.AlgorithmIdentifier{}, nil, err
	}
	a, err := pkix.ParseAlgorithmIdentifier(f[0])
	if err != nil || !f[1].IsUniversal(der.TagOctetString) {
		return a, nil, malformed("message imprint")
	}
	digest, err := f[1].OctetString()
	if err != nil || len(digest) > maxImprint {
		return a, nil, malformed("message imprint")
	}
	return a, digest, nil
}

// ParseRequest reads a request of at most 64 KiB.
//
// A zero field of limits means the default of this package; MaxMessageOverhead
// bounds the size of the input.
func ParseRequest(data []byte, limits policy.Limits) (*Request, error) {
	const what = "time-stamp request"
	e, err := decode(data, maxRequestSize, limits, what)
	if err != nil {
		return nil, err
	}
	f, err := sequence(e, 2, 6, what)
	if err != nil {
		return nil, err
	}
	if v, err := integer(f[0], what); err != nil || !v.IsInt64() || v.Int64() != 1 {
		return nil, malformed(what + ": version")
	}
	r := &Request{Raw: e.Raw, imprint: f[1].Raw}
	if r.HashAlgorithm, r.Digest, err = imprintOf(f[1]); err != nil {
		return nil, err
	}
	f = f[2:]
	if len(f) > 0 && f[0].IsUniversal(der.TagOID) {
		if r.TSAPolicy, err = f[0].OID(); err != nil {
			return nil, malformed(what)
		}
		f = f[1:]
	}
	if len(f) > 0 && f[0].IsUniversal(der.TagInteger) {
		if r.Nonce, err = integer(f[0], what); err != nil {
			return nil, err
		}
		f = f[1:]
	}
	if len(f) > 0 && f[0].IsUniversal(der.TagBoolean) {
		if r.CertReq, err = f[0].Bool(); err != nil {
			return nil, malformed(what)
		}
		f = f[1:]
	}
	if len(f) > 0 && f[0].IsContext(0) {
		if r.Extensions, err = extensionsOf(f[0], what); err != nil {
			return nil, err
		}
		f = f[1:]
	}
	if len(f) != 0 {
		return nil, malformed(what)
	}
	return r, nil
}

// extensionsOf reads an implicitly tagged Extensions.
func extensionsOf(e der.Element, what string) (pkix.Extensions, error) {
	list, err := e.Children()
	if err != nil || !e.Constructed || len(list) == 0 || len(list) > 64 {
		return nil, malformed(what + ": extensions")
	}
	var out pkix.Extensions
	for _, item := range list {
		f, err := sequence(item, 2, 3, what)
		if err != nil {
			return nil, err
		}
		var x pkix.Extension
		if x.ID, err = f[0].OID(); err != nil || !f[0].IsUniversal(der.TagOID) {
			return nil, malformed(what + ": extensions")
		}
		if len(f) == 3 {
			if x.Critical, err = f[1].Bool(); err != nil || !f[1].IsUniversal(der.TagBoolean) {
				return nil, malformed(what + ": extensions")
			}
		}
		last := f[len(f)-1]
		if x.Value, err = last.OctetString(); err != nil || !last.IsUniversal(der.TagOctetString) {
			return nil, malformed(what + ": extensions")
		}
		out = append(out, x)
	}
	return out, nil
}

// Status is the PKIStatus of a response.
type Status int

// The statuses of RFC 3161 2.4.2.
const (
	Granted Status = iota
	GrantedWithMods
	Rejection
	Waiting
	RevocationWarning
	RevocationNotification
)

var statusNames = [...]string{"granted", "granted-with-mods", "rejection", "waiting", "revocation-warning", "revocation-notification"}

// String returns a short name.
func (s Status) String() string {
	if s >= 0 && int(s) < len(statusNames) {
		return statusNames[s]
	}
	return "unknown status"
}

// Failure is the PKIFailureInfo of a refusal; bit n of it is the value 1<<n.
type Failure uint32

// The failure bits of RFC 3161 2.4.2.
const (
	BadAlg              Failure = 1 << 0
	BadRequest          Failure = 1 << 2
	BadDataFormat       Failure = 1 << 5
	TimeNotAvailable    Failure = 1 << 14
	UnacceptedPolicy    Failure = 1 << 15
	UnacceptedExtension Failure = 1 << 16
	AddInfoNotAvailable Failure = 1 << 17
	SystemFailure       Failure = 1 << 25
)

var failureNames = []struct {
	bit  Failure
	name string
}{
	{BadAlg, "badAlg"}, {BadRequest, "badRequest"}, {BadDataFormat, "badDataFormat"},
	{TimeNotAvailable, "timeNotAvailable"}, {UnacceptedPolicy, "unacceptedPolicy"},
	{UnacceptedExtension, "unacceptedExtension"}, {AddInfoNotAvailable, "addInfoNotAvailable"},
	{SystemFailure, "systemFailure"},
}

// Names returns the names of the bits that are set, as RFC 3161 writes them.
func (f Failure) Names() []string {
	var out []string
	for _, x := range failureNames {
		if f&x.bit != 0 {
			out = append(out, x.name)
		}
	}
	return out
}

// Response is a TimeStampResp (RFC 3161 2.4.2). Parsing verifies nothing; see
// Verify.
type Response struct {
	Raw    []byte
	Status Status
	// StatusStrings is free text of the authority and Failures why it refused.
	StatusStrings []string
	Failures      Failure
	// Token is the time-stamp token, a CMS ContentInfo, and Info its content.
	// Both are nil when there is none.
	Token []byte
	Info  *Info
	// Bare is true when the data was a token without a response around it.
	Bare bool
}

// ParseResponse reads a response of at most 1 MiB. A bare token is accepted
// and marked.
//
// A zero field of limits means the default of this package; MaxMessageOverhead
// bounds the size of the input.
func ParseResponse(data []byte, limits policy.Limits) (*Response, error) {
	const what = "time-stamp response"
	e, err := decode(data, maxResponseSize, limits, what)
	if err != nil {
		return nil, err
	}
	f, err := sequence(e, 1, 2, what)
	if err != nil {
		return nil, err
	}
	r := &Response{Raw: e.Raw}
	if f[0].IsUniversal(der.TagOID) {
		id, err := f[0].OID()
		if err != nil || !id.Equal(oidSignedData) {
			return nil, malformed(what)
		}
		r.Bare, r.Token = true, e.Raw
		r.Info, err = tokenInfo(r.Token)
		return r, err
	}
	info, err := sequence(f[0], 1, 3, what)
	if err != nil {
		return nil, err
	}
	status, err := integer(info[0], what)
	if err != nil || !status.IsInt64() || status.Int64() < 0 || status.Int64() >= int64(len(statusNames)) {
		return nil, malformed(what + ": status")
	}
	r.Status = Status(status.Int64())
	info = info[1:]
	if len(info) > 0 && info[0].IsUniversal(der.TagSequence) {
		list, err := sequence(info[0], 1, 16, what)
		if err != nil {
			return nil, err
		}
		for _, s := range list {
			text, err := s.Text()
			if err != nil || !s.IsUniversal(der.TagUTF8String) {
				return nil, malformed(what + ": status string")
			}
			r.StatusStrings = append(r.StatusStrings, strings.ToValidUTF8(text, "\uFFFD"))
		}
		info = info[1:]
	}
	if len(info) > 0 && info[0].IsUniversal(der.TagBitString) {
		bits, _, err := info[0].BitString()
		if err != nil {
			return nil, malformed(what + ": failure")
		}
		for i := 0; i < 32 && i/8 < len(bits); i++ {
			if bits[i/8]&(0x80>>(i%8)) != 0 {
				r.Failures |= 1 << i
			}
		}
		info = info[1:]
	}
	if len(info) != 0 {
		return nil, malformed(what)
	}
	if len(f) == 2 {
		r.Token = f[1].Raw
		if r.Info, err = tokenInfo(r.Token); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func tokenInfo(token []byte) (*Info, error) {
	sd, err := cms.ParseSignedData(token, policy.Limits{})
	if err != nil {
		return nil, err
	}
	if !sd.ContentType.Equal(OIDTSTInfo) || sd.Content == nil {
		return nil, malformed("token: it does not carry a TSTInfo")
	}
	return ParseInfo(sd.Content, policy.Limits{})
}

// Accuracy bounds how far the time of a token may be from the true time.
type Accuracy struct {
	Seconds, Millis, Micros int
}

// Duration returns the sum.
func (a Accuracy) Duration() time.Duration {
	return time.Duration(a.Seconds)*time.Second + time.Duration(a.Millis)*time.Millisecond + time.Duration(a.Micros)*time.Microsecond
}

// Info is a TSTInfo (RFC 3161 2.4.2), the signed content of a token.
type Info struct {
	// Raw is the structure as received, which the signature covers.
	Raw           []byte
	TSAPolicy     asn1.ObjectIdentifier
	HashAlgorithm pkix.AlgorithmIdentifier
	Digest        []byte
	SerialNumber  *big.Int
	Time          time.Time
	Accuracy      *Accuracy
	Ordering      bool
	Nonce         *big.Int
	// TSA is the authority's name, when given.
	TSA        *pkix.GeneralName
	Extensions pkix.Extensions
}

// Hash returns the hash of the imprint, or zero when it is not a known one.
func (i *Info) Hash() crypto.Hash { return hashOf(i.HashAlgorithm) }

// ParseInfo reads a TSTInfo.
//
// A zero field of limits means the default of this package; MaxMessageOverhead
// bounds the size of the input.
func ParseInfo(data []byte, limits policy.Limits) (*Info, error) {
	const what = "TSTInfo"
	e, err := decode(data, maxResponseSize, limits, what)
	if err != nil {
		return nil, err
	}
	f, err := sequence(e, 5, 10, what)
	if err != nil {
		return nil, err
	}
	if v, err := integer(f[0], what); err != nil || !v.IsInt64() || v.Int64() != 1 {
		return nil, malformed(what + ": version")
	}
	r := &Info{Raw: e.Raw}
	if !f[1].IsUniversal(der.TagOID) {
		return nil, malformed(what)
	}
	if r.TSAPolicy, err = f[1].OID(); err != nil {
		return nil, malformed(what)
	}
	if r.HashAlgorithm, r.Digest, err = imprintOf(f[2]); err != nil {
		return nil, err
	}
	// Serial numbers are up to 160 bits (RFC 3161 2.4.2). Some authorities
	// encode them as negative INTEGERs, which only have to be unique.
	if r.SerialNumber, err = integer(f[3], what); err != nil || r.SerialNumber.BitLen() > 160 {
		return nil, malformed(what + ": serial number")
	}
	if r.Time, err = parseTime(f[4]); err != nil {
		return nil, err
	}
	f = f[5:]
	if len(f) > 0 && f[0].IsUniversal(der.TagSequence) {
		if r.Accuracy, err = accuracyOf(f[0]); err != nil {
			return nil, err
		}
		f = f[1:]
	}
	if len(f) > 0 && f[0].IsUniversal(der.TagBoolean) {
		if r.Ordering, err = f[0].Bool(); err != nil {
			return nil, malformed(what)
		}
		f = f[1:]
	}
	if len(f) > 0 && f[0].IsUniversal(der.TagInteger) {
		if r.Nonce, err = integer(f[0], what); err != nil {
			return nil, err
		}
		f = f[1:]
	}
	if len(f) > 0 && f[0].IsContext(0) {
		inner, err := f[0].Explicit()
		if err != nil {
			return nil, malformed(what + ": tsa")
		}
		g, err := pkix.ParseGeneralName(inner.Raw)
		if err != nil {
			return nil, err
		}
		r.TSA, f = &g, f[1:]
	}
	if len(f) > 0 && f[0].IsContext(1) {
		if r.Extensions, err = extensionsOf(f[0], what); err != nil {
			return nil, err
		}
		f = f[1:]
	}
	if len(f) != 0 {
		return nil, malformed(what)
	}
	return r, nil
}

// parseTime reads the GeneralizedTime of RFC 3161 2.4.2: UTC, seconds, and a
// fraction without trailing zeros.
func parseTime(e der.Element) (time.Time, error) {
	bad := malformed("genTime")
	s := string(e.Content)
	if !e.IsUniversal(der.TagGeneralizedTime) || e.Constructed || len(s) < 15 || len(s) > 25 || s[len(s)-1] != 'Z' {
		return time.Time{}, bad
	}
	if len(s) > 15 {
		if s[14] != '.' || len(s) == 16 || s[len(s)-2] == '0' {
			return time.Time{}, bad
		}
		for i := 15; i < len(s)-1; i++ {
			if s[i] < '0' || s[i] > '9' {
				return time.Time{}, bad
			}
		}
	}
	t, err := time.Parse("20060102150405", s[:14])
	if err != nil {
		return time.Time{}, bad
	}
	if len(s) > 15 {
		digits := (s[15:len(s)-1] + "000000000")[:9]
		n := 0
		for i := range 9 {
			n = n*10 + int(digits[i]-'0')
		}
		t = t.Add(time.Duration(n))
	}
	return t, nil
}

func accuracyOf(e der.Element) (*Accuracy, error) {
	bad := malformed("accuracy")
	f, err := sequence(e, 0, 3, "accuracy")
	if err != nil {
		return nil, err
	}
	a := &Accuracy{}
	for _, x := range f {
		n, err := x.Int64()
		if err != nil || x.Constructed || n < 0 || n > 1<<31-1 {
			return nil, bad
		}
		switch {
		case x.IsUniversal(der.TagInteger):
			a.Seconds = int(n)
		case x.IsContext(0) && n >= 1 && n <= 999:
			a.Millis = int(n)
		case x.IsContext(1) && n >= 1 && n <= 999:
			a.Micros = int(n)
		default:
			return nil, bad
		}
	}
	return a, nil
}
