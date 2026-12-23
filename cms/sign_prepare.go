package cms

import (
	"bytes"
	"crypto"
	"encoding/asn1"
	"fmt"
	"io"
	"slices"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// ToBeSigned is what one signer of a [Prepared] message has to sign.
type ToBeSigned struct {
	// Data is the signed message: the DER signed attributes. Ed25519, Ed448
	// and the post-quantum keys sign these octets, with crypto.Hash(0). It is
	// nil for a signer without signed attributes.
	Data []byte
	// Hash and Digest are what RSA and ECDSA keys sign. For RSASSA-PSS the
	// salt is as long as the digest, or as long as an id-RSASSA-PSS key
	// demands. For Ed448 and the post-quantum keys Hash is zero and Digest nil.
	Hash   crypto.Hash
	Digest []byte
}

// Prepared is a SignedData awaiting its signature values, for signing that
// happens elsewhere or later. It serializes with MarshalBinary.
type Prepared struct {
	plan plan
}

// Prepare builds everything but the signatures. The signers need no Key. The
// content is read once and not held. The signing time, the policy decision and
// the choice between an attached and a detached message are made now.
//
// Ed25519 and Ed448 without signed attributes sign the content itself and
// cannot be prepared.
func Prepare(content io.Reader, signers []Signer, opts *SignOptions) (*Prepared, error) {
	p, err := newPlan(signers, opts, false)
	if err != nil {
		return nil, err
	}
	if p.needsContent() {
		return nil, unsupported("two-phase signing with EdDSA without signed attributes")
	}
	if err := p.read(io.Discard, content); err != nil {
		return nil, err
	}
	p.random = nil
	return &Prepared{*p}, nil
}

// PrepareDigest is [Prepare] for content of which only the digest is at hand.
// The message is detached, whatever SignOptions.Detached says.
//
// h names the algorithm of digest. It is used by every signer whose Digest is
// zero, and no signer may ask for another. For Ed448 signers, h is zero, as
// [Signer.DigestAlgorithm] reports, and digest is SHAKE256 with 64 octets of
// output. A digest of the wrong length gives an error matching
// onecrypto.ErrFormat. Signers without signed attributes are refused.
//
// Nothing can check that digest is the digest of the content meant: whoever
// supplies it decides what is signed.
func PrepareDigest(h crypto.Hash, digest []byte, signers []Signer, opts *SignOptions) (*Prepared, error) {
	p, err := planDigest(h, digest, signers, opts, false)
	if err != nil {
		return nil, err
	}
	p.random = nil
	return &Prepared{*p}, nil
}

// SignDigest signs the digest of content that is not at hand and returns a
// detached SignedData in DER. See [PrepareDigest] for the meaning of h and
// digest; every signer must have a Key.
func SignDigest(h crypto.Hash, digest []byte, signers []Signer, opts *SignOptions) ([]byte, error) {
	p, err := planDigest(h, digest, signers, opts, true)
	if err != nil {
		return nil, err
	}
	signatures, err := p.sign(signers, nil)
	if err != nil {
		return nil, err
	}
	return p.encode(signatures, nil)
}

// planDigest is newPlan for a detached message with a known content digest.
func planDigest(h crypto.Hash, digest []byte, signers []Signer, opts *SignOptions, needKeys bool) (*plan, error) {
	var o SignOptions
	if opts != nil {
		o = *opts
	}
	o.Detached = true
	if isSHAKE(h) {
		return nil, unsupported("digest algorithm")
	}
	signers = slices.Clone(signers)
	for i := range signers {
		if signers[i].Hash == 0 {
			signers[i].Hash = h
		}
	}
	p, err := newPlan(signers, &o, needKeys)
	if err != nil {
		return nil, err
	}
	want := h
	if h == 0 {
		want = hashSHAKE256
		if len(p.signers) > 0 && p.signers[0].scheme.hash == hashSHAKE128 {
			want = hashSHAKE128
		}
	}
	for _, s := range p.signers {
		switch {
		case s.scheme.hash != want:
			return nil, malformed("call: a signer uses " + digestName(s.scheme.hash) + " and the digest is " + digestName(want))
		case s.bare:
			return nil, malformed("call: signing a digest needs signed attributes")
		}
	}
	if len(digest) != hashSize(want) {
		return nil, malformed("call: " + digestLength(want, len(digest)))
	}
	p.digests = map[crypto.Hash][]byte{want: bytes.Clone(digest)}
	for _, s := range p.signers {
		if s.signedAttributes, err = p.attributes(s, p.contentType, digest); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// digestName names a digest algorithm for an error.
func digestName(h crypto.Hash) string {
	switch h {
	case hashSHAKE256:
		return "SHAKE256"
	case hashSHAKE128:
		return "SHAKE128"
	}
	return h.String()
}

// digestLength says what was wrong with a digest of n octets for h.
func digestLength(h crypto.Hash, n int) string {
	what := fmt.Sprintf("the digest has %d octets and %s gives %d", n, digestName(h), hashSize(h))
	for _, other := range []crypto.Hash{crypto.SHA1, crypto.SHA224, crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		if other != h && hashSize(other) == n {
			return what + "; " + digestName(other) + " gives that many"
		}
	}
	return what
}

// ToBeSigned returns what each signer has to sign, in the order of the
// signers.
func (p *Prepared) ToBeSigned() []ToBeSigned {
	var out []ToBeSigned
	for _, s := range p.plan.signers {
		t := s.toBeSigned(nil, p.plan.digests)
		t.Data = bytes.Clone(t.Data)
		out = append(out, t)
	}
	return out
}

// Complete writes the message with the given signatures, one for each signer
// in the order of [Prepared.ToBeSigned]: PKCS #1 v1.5 or PSS signatures for
// RSA, the DER Ecdsa-Sig-Value for ECDSA, the 64 octets for Ed25519, the 114
// for Ed448, and the encoding of its own
// package for a post-quantum key. Each is
// checked against its certificate before anything is written, and one that
// does not verify returns an error matching onecrypto.ErrTampered.
//
// content is nil for a detached message, which is written in DER. For a
// message that carries its content it must deliver the content that was
// prepared, and the message is written with indefinite lengths. When the
// content differs, Complete returns an error matching onecrypto.ErrTampered
// and leaves an unfinished message that no reader accepts.
func (p *Prepared) Complete(w io.Writer, content io.Reader, signatures [][]byte) error {
	if err := p.checkSignatures(signatures); err != nil {
		return err
	}
	if p.plan.detached != (content == nil) {
		return malformed("call: content is given exactly when the message is not detached")
	}
	if content == nil {
		msg, err := p.plan.encode(signatures, nil)
		if err != nil {
			return err
		}
		_, err = w.Write(msg)
		return err
	}
	return p.plan.stream(w, func(dst io.Writer) ([][]byte, error) {
		if err := p.sameContent(dst, content); err != nil {
			return nil, err
		}
		return signatures, nil
	})
}

// CompleteBytes is [Prepared.Complete] with the message in DER, and returns
// it. content is nil for a detached message. For a message that carries its
// content it must be the content that was prepared; nil then means empty
// content.
func (p *Prepared) CompleteBytes(content []byte, signatures [][]byte) ([]byte, error) {
	if err := p.checkSignatures(signatures); err != nil {
		return nil, err
	}
	if p.plan.detached {
		if content != nil {
			return nil, malformed("call: a detached message is completed without content")
		}
		return p.plan.encode(signatures, nil)
	}
	if content == nil {
		content = []byte{}
	}
	if err := p.sameContent(io.Discard, bytes.NewReader(content)); err != nil {
		return nil, err
	}
	return p.plan.encode(signatures, content)
}

func (p *Prepared) checkSignatures(signatures [][]byte) error {
	switch {
	case len(p.plan.signers) == 0:
		return malformed("call: nothing has been prepared")
	case len(signatures) != len(p.plan.signers):
		return malformed("call: one signature for each signer is needed")
	}
	for i, s := range p.plan.signers {
		if !s.check(s.toBeSigned(nil, p.plan.digests), signatures[i]) {
			return errs.New(errs.ErrTampered, "cms: a signature does not verify with its certificate")
		}
	}
	return nil
}

// sameContent copies content to dst and requires it to be what was prepared.
func (p *Prepared) sameContent(dst io.Writer, content io.Reader) error {
	digests, err := p.plan.hash(dst, content)
	if err != nil {
		return err
	}
	for h, sum := range p.plan.digests {
		if !bytes.Equal(digests[h], sum) {
			return errs.New(errs.ErrTampered, "cms: the content is not the content that was prepared")
		}
	}
	return nil
}

// The serialized state of a Prepared, in DER:
//
//	SEQUENCE {
//	  version INTEGER (1), detached BOOLEAN, contentType OBJECT IDENTIFIER,
//	  certificates SEQUENCE OF Certificate, crls SEQUENCE OF CertificateList,
//	  digests SEQUENCE OF SEQUENCE { AlgorithmIdentifier, OCTET STRING },
//	  signers SEQUENCE OF SEQUENCE {
//	    certificate Certificate, digestAlgorithm AlgorithmIdentifier,
//	    pss BOOLEAN, bySubjectKeyID BOOLEAN,
//	    signedAttributes OCTET STRING,  -- empty when there are none
//	    unsignedAttributes SEQUENCE OF Attribute } }

// MarshalBinary serializes the state. It holds digests of the content and not
// the content itself, and no key.
func (p *Prepared) MarshalBinary() ([]byte, error) {
	if len(p.plan.signers) == 0 {
		return nil, malformed("call: nothing has been prepared")
	}
	sequenceOf := func(b *der.Builder, items [][]byte) {
		b.Sequence(func(b *der.Builder) {
			for _, i := range items {
				b.Raw(i)
			}
		})
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Int64(1)
		b.Bool(p.plan.detached)
		b.OID(p.plan.contentType)
		sequenceOf(b, p.plan.certificates)
		sequenceOf(b, p.plan.crls)
		b.Sequence(func(b *der.Builder) {
			write := func(h crypto.Hash) {
				if sum, ok := p.plan.digests[h]; ok {
					b.Sequence(func(b *der.Builder) {
						digestAlgorithm(b, h)
						b.OctetString(sum)
					})
				}
			}
			for _, d := range digestOIDs {
				write(d.hash)
			}
			write(hashSHAKE256)
			write(hashSHAKE128)
		})
		b.Sequence(func(b *der.Builder) {
			for _, s := range p.plan.signers {
				b.Sequence(func(b *der.Builder) {
					b.Raw(s.certificate.Raw)
					digestAlgorithm(b, s.scheme.hash)
					b.Bool(s.scheme.kind == kindPSS)
					b.Bool(s.bySubjectID)
					b.OctetString(s.signedAttributes)
					b.Sequence(func(b *der.Builder) {
						for _, a := range s.unsigned {
							attributeSet(b, a)
						}
					})
				})
			}
		})
	})
	return b.Bytes()
}

// ParsePrepared restores a state made by MarshalBinary. It checks that the
// state is coherent, among other things that the signed attributes name the
// stated content type and digest, but it cannot tell who made it: a state from
// someone else decides what gets signed. A zero field of limits means its
// default.
func ParsePrepared(data []byte, limits policy.Limits) (*Prepared, error) {
	restored, err := parsePrepared(data, limits.WithDefaults())
	if err != nil {
		return nil, err
	}
	return &Prepared{plan: *restored}, nil
}

// sequence returns the members of a SEQUENCE of exactly n, or of any number
// up to max when n is negative.
func sequence(e der.Element, n, max int) ([]der.Element, error) {
	bad := malformed("prepared state")
	if !e.IsUniversal(der.TagSequence) {
		return nil, bad
	}
	if n < 0 {
		return counted(e, max, "prepared state")
	}
	f, err := members(e, n, "prepared state")
	if err == nil && len(f) != n {
		err = bad
	}
	return f, err
}

func parsePrepared(data []byte, l policy.Limits) (*plan, error) {
	bad := malformed("prepared state")
	root, err := derOptions(l).Decode(data)
	if err != nil {
		return nil, err
	}
	f, err := sequence(root, 7, 0)
	if err != nil {
		return nil, err
	}
	if v, err := f[0].Int64(); err != nil || !f[0].IsUniversal(der.TagInteger) || v != 1 {
		return nil, unsupported("version of the prepared state")
	}
	p := &plan{}
	if !f[1].IsUniversal(der.TagBoolean) || !f[2].IsUniversal(der.TagOID) {
		return nil, bad
	}
	if p.detached, err = f[1].Bool(); err != nil {
		return nil, err
	}
	if p.contentType, err = f[2].OID(); err != nil {
		return nil, err
	}
	for i, list := range []*[][]byte{&p.certificates, &p.crls} {
		items, err := sequence(f[3+i], -1, l.MaxCertificates)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			if !item.IsUniversal(der.TagSequence) {
				return nil, bad
			}
			*list = append(*list, bytes.Clone(item.Raw))
		}
	}
	digests, err := sequence(f[5], -1, len(digestOIDs))
	if err != nil {
		return nil, err
	}
	p.digests = map[crypto.Hash][]byte{}
	for _, d := range digests {
		pair, err := sequence(d, 2, 0)
		if err != nil {
			return nil, err
		}
		hash, ok := digestElement(pair[0])
		if !ok || !pair[1].IsUniversal(der.TagOctetString) || len(pair[1].Content) != hashSize(hash) {
			return nil, bad
		}
		p.digests[hash] = bytes.Clone(pair[1].Content)
	}
	signers, err := sequence(f[6], -1, l.MaxSigners)
	if err != nil {
		return nil, err
	}
	if len(signers) == 0 {
		return nil, bad
	}
	for _, e := range signers {
		s, err := p.parseSigner(e, l)
		if err != nil {
			return nil, err
		}
		p.signers = append(p.signers, s)
	}
	return p, nil
}

// digestElement reads the identifier of a digest new signatures may use.
func digestElement(e der.Element) (crypto.Hash, bool) {
	a, err := pkix.ParseAlgorithmIdentifier(e)
	if err != nil {
		return 0, false
	}
	h, ok := signerDigestHash(a)
	return h, ok && (isSHAKE(h) || writableDigest(h))
}

func (p *plan) parseSigner(e der.Element, l policy.Limits) (*signerPlan, error) {
	bad := malformed("prepared state")
	f, err := sequence(e, 6, 0)
	if err != nil {
		return nil, err
	}
	cert, err := pkix.ParseCertificate(f[0].Raw, nil)
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "cms: prepared state: certificate", err)
	}
	s := Signer{PKIXCertificate: cert}
	var ok bool
	hash, ok := digestElement(f[1])
	if !ok {
		return nil, bad
	}
	// Signer.Digest stays zero for the SHAKE digests, which only a key's
	// default chooses.
	if !isSHAKE(hash) {
		s.Hash = hash
	}
	if !f[2].IsUniversal(der.TagBoolean) || !f[3].IsUniversal(der.TagBoolean) || !f[4].IsUniversal(der.TagOctetString) {
		return nil, bad
	}
	if s.PSS, err = f[2].Bool(); err != nil {
		return nil, err
	}
	if s.SubjectKeyID, err = f[3].Bool(); err != nil {
		return nil, err
	}
	unsigned, err := parseAttributes(f[5], l.MaxAttributes)
	if err != nil {
		return nil, err
	}
	if err := checkExtraAttributes(unsigned, false); err != nil {
		return nil, err
	}
	key, scheme, err := s.scheme()
	if err != nil {
		return nil, err
	}
	if scheme.hash != hash {
		return nil, bad
	}
	sp := &signerPlan{key: key, scheme: scheme, bySubjectID: s.SubjectKeyID, bare: len(f[4].Content) == 0}
	sp.certificate = cert
	if _, ok := sp.certificate.SubjectKeyID(); s.SubjectKeyID && !ok {
		return nil, bad
	}
	for _, a := range unsigned {
		a.Values = slices.Clone(a.Values)
		for i := range a.Values {
			a.Values[i] = bytes.Clone(a.Values[i])
		}
		sp.unsigned = append(sp.unsigned, a)
	}
	digest, ok := p.digests[scheme.hash]
	if !ok {
		return nil, bad
	}
	if sp.bare {
		if scheme.kind.pure() || !p.contentType.Equal(OIDData) {
			return nil, bad
		}
		return sp, nil
	}
	sp.signedAttributes = bytes.Clone(f[4].Content)
	return sp, checkPrepared(sp.signedAttributes, p.contentType, digest, l)
}

// checkPrepared requires signed attributes that are DER and name the content
// type and digest the state speaks of, so that what is signed is what the
// state says.
func checkPrepared(attributes []byte, contentType asn1.ObjectIdentifier, digest []byte, l policy.Limits) error {
	bad := malformed("prepared state: signed attributes")
	e, err := der.Options{DER: true, MaxDepth: l.MaxDepth, MaxElements: l.MaxElements}.Decode(attributes)
	if err != nil {
		return err
	}
	if !e.IsUniversal(der.TagSet) {
		return bad
	}
	attrs, err := parseAttributes(e, l.MaxAttributes)
	if err != nil {
		return err
	}
	var types, digests int
	for _, a := range attrs {
		isType, isDigest := a.Type.Equal(OIDAttributeContentType), a.Type.Equal(OIDAttributeMessageDigest)
		if !isType && !isDigest {
			continue
		}
		if len(a.Values) != 1 {
			return bad
		}
		var want der.Builder
		if isType {
			types++
			want.OID(contentType)
		} else {
			digests++
			want.OctetString(digest)
		}
		if w, err := want.Bytes(); err != nil || !bytes.Equal(w, a.Values[0]) {
			return bad
		}
	}
	if types != 1 || digests != 1 {
		return bad
	}
	return nil
}
