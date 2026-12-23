package cms

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"fmt"
	"io"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/msgsign"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// signerPlan is everything about a new SignerInfo except its signature.
type signerPlan struct {
	key    signerKey
	scheme scheme
	// certificate is the signer's.
	certificate        *pkix.Certificate
	bySubjectID        bool
	signingCertificate SigningCertificate
	// bare is true for a signer without signed attributes.
	bare bool
	// signedAttributes is the DER SET OF that is signed.
	signedAttributes []byte
	extraSigned      []Attribute
	unsigned         []Attribute
}

// plan is a SignedData in the making.
type plan struct {
	contentType asn1.ObjectIdentifier
	detached    bool
	// certificates and crls are those to carry.
	certificates [][]byte
	crls         [][]byte
	signers      []*signerPlan
	// digests of the content, by algorithm.
	digests map[crypto.Hash][]byte

	signingTime time.Time // zero: none
	random      io.Reader
}

// planSigner checks one signer against the policy.
func planSigner(s Signer, pol *policy.Policy, needKey bool) (*signerPlan, error) {
	key, scheme, err := s.scheme()
	if err != nil {
		return nil, err
	}
	if needKey && s.Key == nil {
		return nil, errs.New(errs.ErrWrongKey, "cms: signer without a key")
	}
	if err := checkSigner(s); err != nil {
		return nil, err
	}
	now := time.Now()
	if err := pol.Check(hashAlgorithm(scheme.hash), policy.UseSign, now).Err(); err != nil {
		return nil, err
	}
	if err := pol.CheckKey(key.pub, policy.UseSign, now).Err(); err != nil {
		return nil, err
	}
	c, err := s.certificate()
	if err != nil {
		return nil, err
	}
	if s.SubjectKeyID {
		if _, ok := c.SubjectKeyID(); !ok {
			return nil, errs.New(errs.ErrWrongKey, "cms: the certificate has no subject key identifier")
		}
	}
	return &signerPlan{
		key: key, scheme: scheme, certificate: c, bySubjectID: s.SubjectKeyID, bare: s.NoSignedAttributes,
		extraSigned: s.SignedAttributes, unsigned: s.UnsignedAttributes,
		signingCertificate: s.SigningCertificate,
	}, nil
}

func newPlan(signers []Signer, opts *SignOptions, needKeys bool) (*plan, error) {
	var o SignOptions
	if opts != nil {
		o = *opts
	}
	if len(signers) == 0 {
		return nil, ErrNoSigners
	}
	p := &plan{contentType: o.ContentType, detached: o.Detached}
	if len(p.contentType) == 0 {
		p.contentType = OIDData
	}
	p.setOptions(o)
	for _, s := range signers {
		sp, err := planSigner(s, o.Policy, needKeys)
		if err != nil {
			return nil, err
		}
		// RFC 5652 5.3.
		if sp.bare && !p.contentType.Equal(OIDData) {
			return nil, errs.New(errs.ErrFormat, "cms: signed attributes are required for this content type")
		}
		p.signers = append(p.signers, sp)
	}
	var err error
	if p.certificates, p.crls, err = carried(signers, o); err != nil {
		return nil, err
	}
	// Fail now on a content type that cannot be encoded.
	var b der.Builder
	b.OID(p.contentType)
	if _, err := b.Bytes(); err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "cms: content type", err)
	}
	return p, nil
}

func (p *plan) setOptions(o SignOptions) {
	if !o.NoSigningTime {
		p.signingTime = o.SigningTime
		if p.signingTime.IsZero() {
			p.signingTime = time.Now()
		}
	}
	p.random = o.Rand
	if p.random == nil {
		p.random = rand.Reader
	}
}

// carried returns the certificates and revocation lists to put in a message.
func carried(signers []Signer, o SignOptions) (certificates, crls [][]byte, err error) {
	for _, s := range signers {
		if len(s.Chain) > 0 && len(s.PKIXChain) > 0 {
			return nil, nil, errBothForms
		}
	}
	if len(o.Certificates) > 0 && len(o.PKIXCertificates) > 0 {
		return nil, nil, errBothForms
	}
	if !o.NoCertificates {
		var all [][]byte
		for _, c := range o.Certificates {
			if c == nil || len(c.Raw) == 0 {
				return nil, nil, malformed("certificate")
			}
			all = append(all, c.Raw)
		}
		for _, c := range o.PKIXCertificates {
			if c == nil || len(c.Raw) == 0 {
				return nil, nil, malformed("certificate")
			}
			all = append(all, c.Raw)
		}
		for _, s := range signers {
			chain, err := s.chain()
			if err != nil {
				return nil, nil, err
			}
			all = append(all, chain...)
		}
		seen := map[string]bool{}
		for _, raw := range all {
			if !seen[string(raw)] {
				seen[string(raw)] = true
				certificates = append(certificates, raw)
			}
		}
	}
	for _, crl := range o.CRLs {
		e, err := der.Options{DER: true}.Decode(crl)
		if err != nil || !e.IsUniversal(der.TagSequence) {
			return nil, nil, malformed("revocation list")
		}
		crls = append(crls, crl)
	}
	return certificates, crls, nil
}

// needsContent reports whether a signature is over the content itself and not
// over a digest of it.
func (p *plan) needsContent() bool {
	return slices.ContainsFunc(p.signers, func(s *signerPlan) bool { return s.bare && s.scheme.kind.pure() })
}

// hash copies content to dst and returns its digests, by the algorithms of the
// signers. It refuses content that only signers with signed attributes may
// sign.
func (p *plan) hash(dst io.Writer, content io.Reader) (map[crypto.Hash][]byte, error) {
	if content == nil {
		return nil, malformed("call: no content")
	}
	var hashes hashSet
	for _, s := range p.signers {
		hashes.add(s.scheme.hash)
	}
	attrs := &attrSetDetector{}
	if _, err := io.Copy(io.MultiWriter(hashes.writer(), attrs, dst), content); err != nil {
		return nil, err
	}
	if attrs.found() && slices.ContainsFunc(p.signers, func(s *signerPlan) bool { return s.bare }) {
		return nil, errs.New(errs.ErrFormat, "cms: content that is a set of signed attributes needs signed attributes")
	}
	digests := map[crypto.Hash][]byte{}
	hashes.sumInto(digests)
	return digests, nil
}

// read hashes the content while copying it to dst, and then makes the signed
// attributes.
func (p *plan) read(dst io.Writer, content io.Reader) error {
	digests, err := p.hash(dst, content)
	if err != nil {
		return err
	}
	p.digests = digests
	for _, s := range p.signers {
		if !s.bare {
			if s.signedAttributes, err = p.attributes(s, p.contentType, digests[s.scheme.hash]); err != nil {
				return err
			}
		}
	}
	return nil
}

// signatureAlgorithm writes the identifier of a scheme Signer.scheme made.
func signatureAlgorithm(b *der.Builder, s scheme) {
	// The hash inside RSASSA-PSS-params has NULL parameters for SHA-2 and
	// none for SHA-3 (RFC 4055 2.1).
	hash := func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			for _, d := range digestOIDs {
				if d.hash == s.hash {
					b.OID(d.oid)
				}
			}
			if s.hash != crypto.SHA3_256 && s.hash != crypto.SHA3_384 && s.hash != crypto.SHA3_512 {
				b.Null()
			}
		})
	}
	b.Sequence(func(b *der.Builder) {
		switch s.kind {
		case kindRSA:
			// RFC 3370 3.2.
			b.OID(oidRSAEncryption)
			b.Null()
		case kindPSS:
			b.OID(oidRSAPSS)
			b.Sequence(func(b *der.Builder) {
				b.Explicit(0, hash)
				b.Explicit(1, func(b *der.Builder) {
					b.Sequence(func(b *der.Builder) {
						b.OID(oidMGF1)
						hash(b)
					})
				})
				b.Explicit(2, func(b *der.Builder) { b.Int64(int64(s.salt)) })
			})
		case kindECDSA:
			for _, a := range signatureOIDs {
				if a.kind == kindECDSA && a.hash == s.hash {
					b.OID(a.oid)
				}
			}
		case kindEd25519:
			b.OID(oidEd25519)
		case kindEd448:
			b.OID(oidEd448)
		case kindPQ:
			b.OID(s.oid)
		}
	})
}

func attributeSet(b *der.Builder, a Attribute) {
	b.Sequence(func(b *der.Builder) {
		b.OID(a.Type)
		b.Set(func(b *der.Builder) {
			for _, v := range a.Values {
				b.Raw(v)
			}
		})
	})
}

// signingCertificateAttribute names the signer's certificate by its hash, its
// issuer and its serial number (RFC 5035, or RFC 2634 5.4 for version 1).
func (s *signerPlan) signingCertificateAttribute(attribute func(asn1.ObjectIdentifier, func(*der.Builder))) {
	id, hash := OIDAttributeSigningCertificateV2, crypto.SHA256 // the default of RFC 5035
	switch s.signingCertificate {
	case SigningCertificateNone:
		return
	case SigningCertificateV1:
		// SHA-1 here is fixed by the form, which the caller asked for.
		id, hash = OIDAttributeSigningCertificate, crypto.SHA1
	}
	attribute(id, func(b *der.Builder) {
		certHash := hash.New()
		certHash.Write(s.certificate.Raw)
		b.Sequence(func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.OctetString(certHash.Sum(nil))
					b.Sequence(func(b *der.Builder) {
						// GeneralNames holding one directoryName.
						b.Sequence(func(b *der.Builder) {
							b.Explicit(4, func(b *der.Builder) { b.Raw(s.certificate.Issuer.Raw) })
						})
						b.BigInt(s.certificate.SerialNumber)
					})
				})
			})
		})
	})
}

// attributes encodes the signed attributes of one signer. A nil contentType
// makes those of a countersignature, which has none (RFC 5652 11.4).
func (p *plan) attributes(s *signerPlan, contentType asn1.ObjectIdentifier, digest []byte) ([]byte, error) {
	var out der.Builder
	out.Set(func(b *der.Builder) {
		attribute := func(t asn1.ObjectIdentifier, value func(*der.Builder)) {
			b.Sequence(func(b *der.Builder) {
				b.OID(t)
				b.Set(value)
			})
		}
		if contentType != nil {
			attribute(OIDAttributeContentType, func(b *der.Builder) { b.OID(contentType) })
		}
		attribute(OIDAttributeMessageDigest, func(b *der.Builder) { b.OctetString(digest) })
		if !p.signingTime.IsZero() {
			attribute(OIDAttributeSigningTime, func(b *der.Builder) { b.Time(p.signingTime) })
		}
		s.signingCertificateAttribute(attribute)
		// RFC 6211: the [1] tag replaces that of the AlgorithmIdentifier.
		attribute(OIDAttributeAlgorithmProtection, func(b *der.Builder) {
			var signature der.Builder
			signatureAlgorithm(&signature, s.scheme)
			tagged, err := signature.Bytes()
			b.Sequence(func(b *der.Builder) {
				digestAlgorithm(b, s.scheme.hash)
				if err == nil {
					tagged[0] = 0xa1
					b.Raw(tagged)
				}
			})
		})
		for _, a := range s.extraSigned {
			attributeSet(b, a)
		}
	})
	return out.Bytes()
}

// toBeSigned returns what a signer signs: the signed attributes, or else the
// content, of which data is nil when it is not held. digests are those of the
// content.
func (s *signerPlan) toBeSigned(data []byte, digests map[crypto.Hash][]byte) ToBeSigned {
	t := ToBeSigned{Data: data, Hash: publicHash(s.scheme.hash)}
	if s.signedAttributes != nil {
		t.Data = s.signedAttributes
		// Ed448 and the post-quantum keys have no digest of the message to
		// sign.
		if s.scheme.kind == kindPQ {
			t.Hash = 0
		} else if s.scheme.kind != kindEd448 {
			h := newHash(s.scheme.hash)
			h.Write(t.Data)
			t.Digest = h.Sum(nil)
		}
	} else {
		t.Digest = bytes.Clone(digests[s.scheme.hash])
	}
	return t
}

// check reports whether signature is good for what was to be signed.
func (s *signerPlan) check(t ToBeSigned, signature []byte) bool {
	message := t.Digest
	if s.scheme.kind.pure() {
		message = t.Data
	}
	return s.scheme.verify(s.key.pub, message, signature)
}

// signWith asks key for one signature and checks it, so that a key that
// misbehaves cannot make a message that looks signed.
func (s *signerPlan) signWith(key crypto.Signer, random io.Reader, t ToBeSigned) ([]byte, error) {
	// msgsign gives the key copies, so that what is checked is what was meant.
	input := t.Digest
	var opts crypto.SignerOpts = publicHash(s.scheme.hash)
	switch s.scheme.kind {
	case kindEd25519, kindEd448, kindPQ:
		input, opts = t.Data, crypto.Hash(0)
	case kindPSS:
		opts = &rsa.PSSOptions{SaltLength: s.scheme.salt, Hash: s.scheme.hash}
	}
	// Data is the signed attributes, or the content when there are none and it
	// is held: a key that signs whole messages needs it.
	signature, err := msgsign.Sign(key, random, t.Data, input, opts)
	if err != nil {
		return nil, fmt.Errorf("cms: signing with the key of %q: %w", s.certificate.Subject.String(), err)
	}
	signature = bytes.Clone(signature)
	if !s.check(t, signature) {
		return nil, errs.New(errs.ErrTampered, "cms: the key returned a signature that does not verify with its certificate")
	}
	return signature, nil
}

// sign makes every signature. content is needed only when needsContent.
func (p *plan) sign(signers []Signer, content []byte) ([][]byte, error) {
	out := make([][]byte, len(p.signers))
	for i, s := range p.signers {
		var err error
		if out[i], err = s.signWith(signers[i].Key, p.random, s.toBeSigned(content, p.digests)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// signerInfo appends one SignerInfo.
func (s *signerPlan) signerInfo(b *der.Builder, signature []byte) {
	b.Sequence(func(b *der.Builder) {
		if s.bySubjectID {
			b.Int64(3)
			id, _ := s.certificate.SubjectKeyID()
			b.Primitive(der.ClassContext, 0, id)
		} else {
			b.Int64(1)
			b.Sequence(func(b *der.Builder) {
				b.Raw(s.certificate.Issuer.Raw)
				b.BigInt(s.certificate.SerialNumber)
			})
		}
		digestAlgorithm(b, s.scheme.hash)
		if s.signedAttributes != nil {
			tagged := bytes.Clone(s.signedAttributes)
			tagged[0] = 0xa0
			b.Raw(tagged)
		}
		signatureAlgorithm(b, s.scheme)
		b.OctetString(signature)
		if len(s.unsigned) > 0 {
			b.SetOf(der.ClassContext, 1, func(b *der.Builder) {
				for _, a := range s.unsigned {
					attributeSet(b, a)
				}
			})
		}
	})
}

// version is that of the SignedData (RFC 5652 5.1).
func (p *plan) version() int64 {
	if !p.contentType.Equal(OIDData) || slices.ContainsFunc(p.signers, func(s *signerPlan) bool { return s.bySubjectID }) {
		return 3
	}
	return 1
}

// head appends the version and the digest algorithms.
func (p *plan) head(b *der.Builder) {
	b.Int64(p.version())
	b.Set(func(b *der.Builder) {
		var seen []crypto.Hash
		for _, s := range p.signers {
			if !slices.Contains(seen, s.scheme.hash) {
				seen = append(seen, s.scheme.hash)
				digestAlgorithm(b, s.scheme.hash)
			}
		}
	})
}

// tail appends the certificates, revocation lists and signer infos.
func (p *plan) tail(b *der.Builder, signatures [][]byte) {
	if len(p.certificates) > 0 {
		b.SetOf(der.ClassContext, 0, func(b *der.Builder) {
			for _, c := range p.certificates {
				b.Raw(c)
			}
		})
	}
	if len(p.crls) > 0 {
		b.SetOf(der.ClassContext, 1, func(b *der.Builder) {
			for _, c := range p.crls {
				b.Raw(c)
			}
		})
	}
	b.Set(func(b *der.Builder) {
		for i, s := range p.signers {
			s.signerInfo(b, signatures[i])
		}
	})
}

// encode returns the DER message. A nil content makes it detached.
func (p *plan) encode(signatures [][]byte, content []byte) ([]byte, error) {
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.OID(OIDSignedData)
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				p.head(b)
				b.Sequence(func(b *der.Builder) {
					b.OID(p.contentType)
					if content != nil {
						b.Explicit(0, func(b *der.Builder) { b.OctetString(content) })
					}
				})
				p.tail(b, signatures)
			})
		})
	})
	return b.Bytes()
}

// stream writes an attached message with indefinite lengths. finish copies the
// content into dst and returns the signatures. The closing octets are written
// only when it succeeds.
func (p *plan) stream(w io.Writer, finish func(dst io.Writer) ([][]byte, error)) error {
	out := der.NewWriter(w)
	write := func(f func(*der.Builder)) error {
		var b der.Builder
		f(&b)
		encoded, err := b.Bytes()
		if err == nil {
			_, err = out.Write(encoded)
		}
		return err
	}
	open := func(class der.Class, tag uint32) func() error {
		return func() error { return out.Open(class, tag) }
	}
	sequence, explicit := open(der.ClassUniversal, der.TagSequence), open(der.ClassContext, 0)
	steps := []func() error{
		sequence, // ContentInfo
		func() error { return write(func(b *der.Builder) { b.OID(OIDSignedData) }) },
		explicit,
		sequence, // SignedData
		func() error { return write(p.head) },
		sequence, // EncapsulatedContentInfo
		func() error { return write(func(b *der.Builder) { b.OID(p.contentType) }) },
		explicit,
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	octets, err := out.OctetString(der.ClassUniversal, der.TagOctetString, 0)
	if err != nil {
		return err
	}
	signatures, err := finish(octets)
	if err != nil {
		return err
	}
	for _, step := range []func() error{octets.Close, out.Close, out.Close} { // [0], EncapsulatedContentInfo
		if err := step(); err != nil {
			return err
		}
	}
	if err := write(func(b *der.Builder) { p.tail(b, signatures) }); err != nil {
		return err
	}
	for range 3 { // SignedData, [0], ContentInfo
		if err := out.Close(); err != nil {
			return err
		}
	}
	return nil
}
