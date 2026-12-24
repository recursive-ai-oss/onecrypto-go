package cms

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto"
	"crypto/hmac"
	"crypto/subtle"
	"encoding/asn1"
	"hash"
	"io"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/policy"
)

var oidZlib = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 8}

// encapsulation is what CompressedData, DigestedData and AuthenticatedData
// share: an EncapsulatedContentInfo between a head and a tail.
type encapsulation struct {
	outer       asn1.ObjectIdentifier
	contentType asn1.ObjectIdentifier
	detached    bool
	// head writes what precedes EncapsulatedContentInfo.
	head func(*der.Builder)
	// write copies the content to dst, which discards it when detached, and
	// returns what follows.
	write func(dst io.Writer) (tail func(*der.Builder), err error)
}

func contentTypeOr(t asn1.ObjectIdentifier) asn1.ObjectIdentifier {
	if len(t) == 0 {
		return OIDData
	}
	return t
}

// whole returns the message in DER.
func (c *encapsulation) whole() ([]byte, error) {
	var content bytes.Buffer
	var dst io.Writer = &content
	if c.detached {
		dst = io.Discard
	}
	tail, err := c.write(dst)
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.OID(c.outer)
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				c.head(b)
				b.Sequence(func(b *der.Builder) {
					b.OID(c.contentType)
					if !c.detached {
						b.Explicit(0, func(b *der.Builder) { b.OctetString(content.Bytes()) })
					}
				})
				tail(b)
			})
		})
	})
	return b.Bytes()
}

// stream writes the message as BER with the content in segments. A detached
// message is written in DER.
func (c *encapsulation) stream(w io.Writer) error {
	if c.detached {
		msg, err := c.whole()
		if err == nil {
			_, err = w.Write(msg)
		}
		return err
	}
	var check der.Builder
	check.OID(c.contentType)
	if _, err := check.Bytes(); err != nil {
		return err
	}
	out := der.NewWriter(w)
	sequence := func() error { return out.Open(der.ClassUniversal, der.TagSequence) }
	explicit := func() error { return out.Open(der.ClassContext, 0) }
	steps := []func() error{
		sequence, // ContentInfo
		func() error { return writeBuilt(out, func(b *der.Builder) { b.OID(c.outer) }) },
		explicit,
		sequence,
		func() error { return writeBuilt(out, c.head) },
		sequence, // EncapsulatedContentInfo
		func() error { return writeBuilt(out, func(b *der.Builder) { b.OID(c.contentType) }) },
		explicit,
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	octets, err := out.OctetString(der.ClassUniversal, der.TagOctetString, chunkSize)
	if err != nil {
		return err
	}
	tail, err := c.write(octets)
	if err != nil {
		return err
	}
	for _, step := range []func() error{octets.Close, out.Close, out.Close} {
		if err := step(); err != nil {
			return err
		}
	}
	if err := writeBuilt(out, tail); err != nil {
		return err
	}
	for range 3 {
		if err := out.Close(); err != nil {
			return err
		}
	}
	return nil
}

// CompressOptions controls compression. A nil *CompressOptions is the zero
// value.
type CompressOptions struct {
	// ContentType is the type of the content. Empty means id-data.
	ContentType asn1.ObjectIdentifier
}

func compression(content io.Reader, opts *CompressOptions) *encapsulation {
	var o CompressOptions
	if opts != nil {
		o = *opts
	}
	return &encapsulation{
		outer: OIDCompressedData, contentType: contentTypeOr(o.ContentType),
		// RFC 3274 1.1: version 0, and no parameters for zlib.
		head: func(b *der.Builder) {
			b.Int64(0)
			b.Sequence(func(b *der.Builder) { b.OID(oidZlib) })
		},
		write: func(dst io.Writer) (func(*der.Builder), error) {
			z := zlib.NewWriter(dst)
			if _, err := io.Copy(z, content); err != nil {
				return nil, err
			}
			return func(*der.Builder) {}, z.Close()
		},
	}
}

// Compress writes content as a CompressedData (RFC 3274, zlib) to w, with
// indefinite lengths (BER) and without holding the content in memory.
// Compression gives no integrity and no secrecy. The size of compressed data
// depends on what it holds, so do not compress secrets together with text an
// attacker chooses.
func Compress(w io.Writer, content io.Reader, opts *CompressOptions) error {
	return compression(content, opts).stream(w)
}

// CompressBytes returns content as a CompressedData in DER. See [Compress].
func CompressBytes(content []byte, opts *CompressOptions) ([]byte, error) {
	return compression(bytes.NewReader(content), opts).whole()
}

// sourceReader counts what is read and remembers the error of its source,
// which the decompressor would otherwise report as its own.
type sourceReader struct {
	r   io.Reader
	n   int64
	err error
}

func (s *sourceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.n += int64(n)
	if err != nil && err != io.EOF {
		s.err = err
	}
	return n, err
}

// openClear opens a message whose content is not encrypted.
func openClear(msg io.Reader, l policy.Limits, t asn1.ObjectIdentifier, detached bool) (*envelopeReader, error) {
	r, err := openEnvelope(msg, l, t)
	if err != nil {
		return nil, err
	}
	switch {
	case !detached && r.content == nil:
		return nil, malformed("call: the content is detached")
	case detached && r.content != nil:
		return nil, malformed("call: the content is not detached")
	}
	return r, nil
}

// DecompressOptions controls Decompress. A nil *DecompressOptions is the zero
// value.
type DecompressOptions struct {
	// Policy sets the limits. Nil means policy.Standard.
	Policy *policy.Policy
}

// Decompress reads a CompressedData from msg, writes its content to w and
// returns the content type. It produces at most the MaxDecompressedSize of the
// policy, and no more per input byte than MaxDecompressionRatio when that is
// set (a nil policy means policy.Standard). Compression gives no integrity beyond a
// checksum against accidents: discard the output on error.
func Decompress(w io.Writer, msg io.Reader, opts *DecompressOptions) (asn1.ObjectIdentifier, error) {
	if w == nil {
		w = io.Discard
	}
	var p *policy.Policy
	if opts != nil {
		p = opts.Policy
	}
	if p == nil {
		p = stdpolicy.Get()
	}
	l := p.Limits.WithDefaults()
	r, err := openClear(msg, l, OIDCompressedData, false)
	if err != nil {
		return nil, err
	}
	if !r.algorithm.Algorithm.Equal(oidZlib) || !r.algorithm.HasNullOrNoParameters() {
		return nil, unsupported("compression algorithm " + r.algorithm.Algorithm.String())
	}
	source := &sourceReader{r: r.content}
	buffered := bufio.NewReader(source)
	failed := func(err error) error {
		if source.err != nil {
			return source.err
		}
		return errs.Wrap(errs.ErrFormat, "cms: malformed compressed data", err)
	}
	z, err := zlib.NewReader(buffered)
	if err != nil {
		return nil, failed(err)
	}
	ratio := int64(l.MaxDecompressionRatio)
	exceeds := func(out int64) bool { return ratio > 0 && out/ratio > source.n }
	buf := make([]byte, chunkSize)
	total := int64(0)
	for {
		n, err := z.Read(buf)
		if total += int64(n); total > l.MaxDecompressedSize {
			return nil, limited("decompressed size")
		}
		if exceeds(total) {
			return nil, limited("decompression ratio")
		}
		if _, werr := w.Write(buf[:n]); werr != nil {
			return nil, werr
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, failed(err)
		}
	}
	// Nothing may follow the zlib stream inside the content.
	if _, err := buffered.ReadByte(); err != io.EOF {
		if err == nil {
			err = errs.New(errs.ErrFormat, "data after the compressed stream")
		}
		return nil, failed(err)
	}
	return r.contentType, r.finish()
}

// DigestOptions controls DigestedData. A nil *DigestOptions is the zero value.
type DigestOptions struct {
	// Hash is the digest algorithm. Zero means SHA-256. SHA-1 and MD5 are
	// never written.
	Hash crypto.Hash
	// ContentType is the type of the content. Empty means id-data.
	ContentType asn1.ObjectIdentifier
	// Detached leaves the content out of the message.
	Detached bool
	// Policy judges the digest algorithm. Nil means policy.Standard.
	Policy *policy.Policy
}

func digesting(content io.Reader, opts *DigestOptions) (*encapsulation, error) {
	var o DigestOptions
	if opts != nil {
		o = *opts
	}
	h := o.Hash
	if h == 0 {
		h = crypto.SHA256
	}
	if !writableDigest(h) {
		return nil, errs.New(errs.ErrPolicy, "cms: this digest is not written")
	}
	if err := o.Policy.Check(hashAlgorithm(h), policy.UseSign, time.Time{}).Err(); err != nil {
		return nil, err
	}
	c := &encapsulation{outer: OIDDigestedData, contentType: contentTypeOr(o.ContentType), detached: o.Detached}
	c.head = func(b *der.Builder) {
		// RFC 5652 7.
		if c.contentType.Equal(OIDData) {
			b.Int64(0)
		} else {
			b.Int64(2)
		}
		digestAlgorithm(b, h)
	}
	c.write = func(dst io.Writer) (func(*der.Builder), error) {
		state := h.New()
		if _, err := io.Copy(io.MultiWriter(state, dst), content); err != nil {
			return nil, err
		}
		return func(b *der.Builder) { b.OctetString(state.Sum(nil)) }, nil
	}
	return c, nil
}

// Digest writes content as a DigestedData (RFC 5652 7), which detects
// accidental damage only: anyone who changes the content can change the digest.
// Attached content is not held in memory and is written as BER.
func Digest(w io.Writer, content io.Reader, opts *DigestOptions) error {
	c, err := digesting(content, opts)
	if err != nil {
		return err
	}
	return c.stream(w)
}

// DigestBytes returns a DigestedData in DER. See [Digest].
func DigestBytes(content []byte, opts *DigestOptions) ([]byte, error) {
	c, err := digesting(bytes.NewReader(content), opts)
	if err != nil {
		return nil, err
	}
	return c.whole()
}

// VerifyDigestOptions controls VerifyDigest. A nil *VerifyDigestOptions is the
// zero value.
type VerifyDigestOptions struct {
	// Policy judges the digest algorithm and sets the limits. Nil means
	// policy.Standard.
	Policy *policy.Policy
}

func (o *VerifyDigestOptions) policy() *policy.Policy {
	if o == nil {
		return nil
	}
	return o.Policy
}

// DigestResult describes a DigestedData that matched its content.
type DigestResult struct {
	ContentType asn1.ObjectIdentifier
	Hash        crypto.Hash
	Warnings    []policy.Decision
}

// VerifyDigest reads a DigestedData, writes its content to w and checks the
// digest, which shows that the content was not damaged by accident and nothing
// more. What has been written is unverified until the error is nil.
func VerifyDigest(w io.Writer, msg io.Reader, opts *VerifyDigestOptions) (*DigestResult, error) {
	if w == nil {
		w = io.Discard
	}
	return verifyDigest(w, msg, nil, opts.policy())
}

// VerifyDigestDetached is [VerifyDigest] for a message without its content.
func VerifyDigestDetached(msg, content io.Reader, opts *VerifyDigestOptions) (*DigestResult, error) {
	return verifyDigest(io.Discard, msg, content, opts.policy())
}

func verifyDigest(w io.Writer, msg, detached io.Reader, p *policy.Policy) (*DigestResult, error) {
	if p == nil {
		p = stdpolicy.Get()
	}
	r, err := openClear(msg, p.Limits.WithDefaults(), OIDDigestedData, detached != nil)
	if err != nil {
		return nil, err
	}
	h, ok := digestHash(r.algorithm)
	if !ok {
		return nil, unsupported("digest algorithm " + r.algorithm.Algorithm.String())
	}
	decision := p.Check(hashAlgorithm(h), policy.UseVerify, time.Time{})
	if err := decision.Err(); err != nil {
		return nil, err
	}
	res := &DigestResult{ContentType: r.contentType, Hash: h}
	if decision.Verdict == policy.Flagged {
		res.Warnings = []policy.Decision{decision}
	}
	content := r.content
	if detached != nil {
		content = detached
	}
	state := h.New()
	if _, err := io.Copy(io.MultiWriter(state, w), content); err != nil {
		return nil, err
	}
	if err := r.finish(); err != nil {
		return nil, err
	}
	if !bytes.Equal(state.Sum(nil), r.mac) {
		return nil, errs.New(errs.ErrTampered, "cms: the content does not match the digest")
	}
	return res, nil
}

// AuthenticateOptions controls AuthenticatedData. A nil *AuthenticateOptions is
// the zero value.
type AuthenticateOptions struct {
	// MAC is the hash of HMAC: SHA-256 (zero), SHA-384 or SHA-512.
	MAC crypto.Hash
	// ContentType is the type of the content. Empty means id-data.
	ContentType asn1.ObjectIdentifier
	// Detached leaves the content out of the message.
	Detached bool
	// NoAuthAttributes computes the MAC over the content itself. It is allowed
	// for id-data only (RFC 5652 9.1).
	NoAuthAttributes bool
	// AuthAttributes are covered by the MAC. The content type and the message
	// digest are written by the library and may not be given.
	AuthAttributes []Attribute
	// UnauthAttributes are not covered.
	UnauthAttributes []Attribute
	// Policy judges algorithms and keys. Nil means policy.Standard.
	Policy *policy.Policy
	// Rand replaces crypto/rand in tests. It must not be set otherwise.
	Rand io.Reader
}

func authenticating(content io.Reader, to []Recipient, opts *AuthenticateOptions) (*encapsulation, error) {
	var o AuthenticateOptions
	if opts != nil {
		o = *opts
	}
	_, e := optionsOf(&EncryptOptions{Policy: o.Policy, Rand: o.Rand, ContentType: o.ContentType})
	h := o.MAC
	if h == 0 {
		h = crypto.SHA256
	}
	var macOID asn1.ObjectIdentifier
	for _, k := range prfOIDs {
		if k.hash == h && (h == crypto.SHA256 || h == crypto.SHA384 || h == crypto.SHA512) {
			macOID = k.oid
		}
	}
	if macOID == nil {
		return nil, errs.New(errs.ErrPolicy, "cms: MACs are written with SHA-256, SHA-384 or SHA-512")
	}
	if err := e.allow(hashAlgorithm(h)); err != nil {
		return nil, err
	}
	if o.NoAuthAttributes && (len(o.AuthAttributes) > 0 || !e.contentType.Equal(OIDData)) {
		return nil, errs.New(errs.ErrFormat, "cms: authenticated attributes are needed for these options")
	}
	if err := checkOtherAttributes(o.AuthAttributes, OIDAttributeContentType, OIDAttributeMessageDigest); err != nil {
		return nil, err
	}
	if err := checkOtherAttributes(o.UnauthAttributes); err != nil {
		return nil, err
	}
	// The MAC key is as long as the digest.
	key, err := e.read(h.Size())
	if err != nil {
		return nil, err
	}
	recipients, _, err := e.recipientInfos(to, key)
	if err != nil {
		return nil, err
	}
	c := &encapsulation{outer: OIDAuthenticatedData, contentType: e.contentType, detached: o.Detached}
	c.head = func(b *der.Builder) {
		b.Int64(0) // RFC 5652 9.1
		b.Set(func(b *der.Builder) {
			for _, r := range recipients {
				b.Raw(r)
			}
		})
		b.Sequence(func(b *der.Builder) {
			b.OID(macOID)
			b.Null()
		})
		if !o.NoAuthAttributes {
			b.Constructed(der.ClassContext, 1, func(b *der.Builder) {
				for _, d := range digestOIDs {
					if d.hash == h {
						b.OID(d.oid)
					}
				}
			})
		}
	}
	c.write = func(dst io.Writer) (func(*der.Builder), error) {
		mac := hmac.New(h.New, key)
		clear(key)
		var state hash.Hash = mac
		if !o.NoAuthAttributes {
			state = h.New()
		}
		attrs := &attrSetDetector{}
		if _, err := io.Copy(io.MultiWriter(state, attrs, dst), content); err != nil {
			return nil, err
		}
		if o.NoAuthAttributes && attrs.found() {
			return nil, errs.New(errs.ErrFormat, "cms: content that is a set of attributes needs authenticated attributes")
		}
		var attributes []byte
		if !o.NoAuthAttributes {
			var b der.Builder
			b.Set(func(b *der.Builder) {
				var value der.Builder
				value.OID(c.contentType)
				encoded, _ := value.Bytes()
				attributeSet(b, Attribute{Type: OIDAttributeContentType, Values: [][]byte{encoded}})
				b.Sequence(func(b *der.Builder) {
					b.OID(OIDAttributeMessageDigest)
					b.Set(func(b *der.Builder) { b.OctetString(state.Sum(nil)) })
				})
				for _, a := range o.AuthAttributes {
					attributeSet(b, a)
				}
			})
			var err error
			if attributes, err = b.Bytes(); err != nil {
				return nil, err
			}
			mac.Write(attributes)
		}
		tag := mac.Sum(nil)
		return func(b *der.Builder) {
			if attributes != nil {
				// authAttrs [2] IMPLICIT: the SET OF under another tag.
				set := bytes.Clone(attributes)
				set[0] = 0xa2
				b.Raw(set)
			}
			b.OctetString(tag)
			if len(o.UnauthAttributes) > 0 {
				b.SetOf(der.ClassContext, 3, func(b *der.Builder) {
					for _, a := range o.UnauthAttributes {
						attributeSet(b, a)
					}
				})
			}
		}, nil
	}
	return c, nil
}

// Authenticate writes content as an AuthenticatedData (RFC 5652 9): readable
// by anyone, with an HMAC that the recipients can check. Every recipient holds
// the MAC key, so any of them can forge a message to the others: it does not
// show who wrote the content. Attached content is not held in memory and is
// written as BER. Nothing is written when a recipient, an option or the policy
// is at fault.
func Authenticate(w io.Writer, content io.Reader, to []Recipient, opts *AuthenticateOptions) error {
	c, err := authenticating(content, to, opts)
	if err != nil {
		return err
	}
	return c.stream(w)
}

// AuthenticateBytes returns an AuthenticatedData in DER. See [Authenticate].
func AuthenticateBytes(content []byte, to []Recipient, opts *AuthenticateOptions) ([]byte, error) {
	c, err := authenticating(bytes.NewReader(content), to, opts)
	if err != nil {
		return nil, err
	}
	return c.whole()
}

// AuthenticatedResult describes an AuthenticatedData whose MAC checked.
type AuthenticatedResult struct {
	ContentType asn1.ObjectIdentifier
	// MAC is the hash of the HMAC.
	MAC crypto.Hash
	// Key is the index of the RecipientKey that opened the message.
	Key              int
	Warnings         []policy.Decision
	AuthAttributes   []Attribute
	UnauthAttributes []Attribute
}

// VerifyAuthenticated reads an AuthenticatedData, writes its content to w and
// checks the MAC. What has been written is unverified until the error is nil.
//
// A message without a recipient for any of the keys gives an error matching
// onecrypto.ErrWrongKey. Once a recipient matched, every failure of the MAC,
// a wrong key and altered data alike, gives one error matching
// onecrypto.ErrTampered. So does content without authenticated attributes that
// is itself a set of attributes, since the MAC of another message would cover
// it. A MAC key of 16 to 128 bytes is accepted; with
// PKCS #1 v1.5 key transport it must be as long as the digest.
func VerifyAuthenticated(w io.Writer, msg io.Reader, keys []RecipientKey, opts *DecryptOptions) (*AuthenticatedResult, error) {
	if w == nil {
		w = io.Discard
	}
	return verifyAuthenticated(w, msg, nil, keys, opts)
}

// VerifyAuthenticatedDetached is [VerifyAuthenticated] for a message without
// its content.
func VerifyAuthenticatedDetached(msg, content io.Reader, keys []RecipientKey, opts *DecryptOptions) (*AuthenticatedResult, error) {
	return verifyAuthenticated(io.Discard, msg, content, keys, opts)
}

func verifyAuthenticated(w io.Writer, msg, detached io.Reader, keys []RecipientKey, opts *DecryptOptions) (*AuthenticatedResult, error) {
	d := newDecryption(opts)
	d.anyLength = true
	r, err := openClear(msg, d.limits, OIDAuthenticatedData, detached != nil)
	if err != nil {
		return nil, err
	}
	var h crypto.Hash
	for _, k := range prfOIDs {
		if k.oid.Equal(r.algorithm.Algorithm) && r.algorithm.HasNullOrNoParameters() {
			h = k.hash
		}
	}
	if h == 0 {
		return nil, unsupported("MAC algorithm " + r.algorithm.Algorithm.String())
	}
	if err := d.allow(hashAlgorithm(h)); err != nil {
		return nil, err
	}
	var digest crypto.Hash
	if r.digest != nil {
		var ok bool
		if digest, ok = digestHash(*r.digest); !ok {
			return nil, unsupported("digest algorithm " + r.digest.Algorithm.String())
		}
		if err := d.allow(hashAlgorithm(digest)); err != nil {
			return nil, err
		}
	}
	m, err := match(r.recipients, keys, d.opts.TryEveryPKCS1v15Recipient)
	if err != nil {
		return nil, err
	}
	key, good, err := d.contentKey(m, h.Size())
	if err != nil {
		return nil, err
	}
	mac := hmac.New(h.New, key)
	clear(key)
	// With authenticated attributes the content is digested, and the MAC is
	// over the attributes.
	var state hash.Hash = mac
	if digest != 0 {
		state = digest.New()
	}
	content := r.content
	if detached != nil {
		content = detached
	}
	// Without attributes the MAC is over the content itself, and nothing but
	// the content tells the two apart (RFC 5652 9.2).
	attrs := &attrSetDetector{}
	if _, err := io.Copy(io.MultiWriter(state, attrs, w), content); err != nil {
		return nil, err
	}
	if err := r.finish(); err != nil {
		return nil, err
	}
	matches := 1
	switch {
	case (r.authDER != nil) != (digest != 0):
		return nil, malformed("AuthenticatedData: the digest algorithm and authenticated attributes go together")
	case r.authDER == nil:
		if !r.contentType.Equal(OIDData) {
			return nil, malformed("AuthenticatedData: authenticated attributes are missing")
		}
		if attrs.found() {
			return nil, errs.New(errs.ErrTampered, "cms: the content is a set of authenticated attributes: they can have been stripped")
		}
	default:
		contentType, ok1 := attributeValues(r.authAttributes, OIDAttributeContentType)
		messageDigest, ok2 := attributeValues(r.authAttributes, OIDAttributeMessageDigest)
		if !ok1 || !ok2 || len(messageDigest) != 1 {
			return nil, malformed("AuthenticatedData: authenticated attributes")
		}
		var want der.Builder
		want.OctetString(state.Sum(nil))
		encoded, err := want.Bytes()
		if err != nil {
			return nil, err
		}
		matches = subtle.ConstantTimeCompare(encoded, messageDigest[0])
		if !isOID(contentType, r.contentType) {
			matches = 0
		}
		mac.Write(r.authDER)
	}
	if !hmac.Equal(mac.Sum(nil), r.mac) || matches != 1 || !good {
		return nil, errs.New(errs.ErrTampered, "cms: the message authentication code does not check")
	}
	return &AuthenticatedResult{
		ContentType: r.contentType, MAC: h, Key: m.index, Warnings: d.warnings,
		AuthAttributes: r.authAttributes, UnauthAttributes: r.otherAttributes,
	}, nil
}

// EncryptedData (RFC 5652 8).

func dataEncryption(key []byte, opts *EncryptOptions) (*encryption, error) {
	o, e := optionsOf(opts)
	name := o.Cipher
	if name == "" {
		switch len(key) {
		case 16:
			name = policy.AES128CBC
		case 24:
			name = policy.AES192CBC
		default:
			name = policy.AES256CBC
		}
	}
	// setCipher makes a key; the caller's takes its place.
	if err := e.setCipher(name); err != nil {
		return nil, err
	}
	switch {
	case e.cipher.aead:
		return nil, unsupported("an authenticating cipher in EncryptedData")
	case len(key) != e.cipher.keyLen:
		return nil, errs.New(errs.ErrFormat, "cms: the key does not fit the cipher")
	case len(o.AuthAttributes) > 0:
		return nil, errs.New(errs.ErrFormat, "cms: EncryptedData has no authenticated attributes")
	}
	if err := checkOtherAttributes(e.other); err != nil {
		return nil, err
	}
	e.key = bytes.Clone(key)
	if len(e.other) > 0 {
		e.version = 2
	}
	return e, nil
}

// EncryptData writes content as an EncryptedData under a key of 16, 24 or 32
// bytes that both sides already hold. The cipher is AES-CBC of the key's size:
// nothing shows whether the message was altered, so prefer [Encrypt] with a
// KEK recipient. The content is not held in memory and the output is BER.
func EncryptData(w io.Writer, content io.Reader, key []byte, opts *EncryptOptions) error {
	e, err := dataEncryption(key, opts)
	if err != nil {
		return err
	}
	defer clear(e.key)
	return e.stream(w, content)
}

// EncryptDataBytes returns an EncryptedData in DER. See [EncryptData].
func EncryptDataBytes(content, key []byte, opts *EncryptOptions) ([]byte, error) {
	e, err := dataEncryption(key, opts)
	if err != nil {
		return nil, err
	}
	defer clear(e.key)
	return e.whole(content)
}

// DecryptData reads an EncryptedData. As with [Decrypt], what has been written
// to w is unverified until it returns, and CBC content is never authenticated:
// a wrong key is found by the padding alone, which now and then is right by
// chance.
//
// With CBC content, letting whoever sent a message learn whether this call
// failed, or see what it returned, lets them decrypt other CBC data under the
// same content key byte by byte (the padding oracle of Vaudenay, and EFAIL).
// EncryptedData cannot be authenticated, so it is read only with
// DecryptOptions.AllowUnauthenticated.
func DecryptData(w io.Writer, msg io.Reader, key []byte, opts *DecryptOptions) (*DecryptResult, error) {
	if w == nil {
		w = io.Discard
	}
	return newDecryption(opts).data(w, msg, key)
}

// DecryptDataBytes reads a whole EncryptedData and returns the content only
// when the error is nil. See [DecryptData].
func DecryptDataBytes(msg, key []byte, opts *DecryptOptions) ([]byte, *DecryptResult, error) {
	d := newDecryption(opts)
	d.capped = true
	var out bytes.Buffer
	res, err := d.data(&out, bytes.NewReader(msg), key)
	if err != nil {
		clear(out.Bytes())
		return nil, nil, err
	}
	return out.Bytes(), res, nil
}

func (d *decryption) data(w io.Writer, msg io.Reader, key []byte) (*DecryptResult, error) {
	r, err := openEnvelope(msg, d.limits, OIDEncryptedData)
	if err != nil {
		return nil, err
	}
	c, err := d.cipher(r.algorithm)
	if err != nil {
		return nil, err
	}
	if c.aead {
		return nil, unsupported("an authenticating cipher in EncryptedData")
	}
	if r.content == nil {
		return nil, malformed("message: no encrypted content")
	}
	cek, good := key, len(key) == c.keyLen
	if !good {
		if cek, err = random(c.keyLen); err != nil {
			return nil, err
		}
	}
	if err := d.openCBC(w, r, c, cek, good); err != nil {
		return nil, err
	}
	return &DecryptResult{
		ContentType: r.contentType, Cipher: c.name, Warnings: d.warnings, UnprotectedAttributes: r.otherAttributes,
	}, nil
}
