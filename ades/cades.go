package ades

// CAdES (ETSI EN 319 122-1): reading a message, its signed properties, the
// validation data and the time-stamps it carries.

import (
	"bytes"
	"crypto"
	"encoding/asn1"
	"slices"
	"sync"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/xmldsig"
)

var (
	oidContentTimestamp    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 20}
	oidSignatureTimestamp  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
	oidArchiveTimestampV3  = asn1.ObjectIdentifier{0, 4, 0, 1733, 2, 4}
	oidArchiveTimestampV2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 48}
	oidArchiveTimestampOld = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 27}
	oidATSHashIndexV3      = asn1.ObjectIdentifier{0, 4, 0, 19122, 1, 5}
	oidCertificateValues   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 23}
	oidRevocationValues    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 24}
	oidCommitmentType      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 16}
	oidSignaturePolicy     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 15}
	oidPolicyURI           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 5, 1}
	oidContentHints        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 4}
	oidMimeType            = asn1.ObjectIdentifier{0, 4, 0, 1733, 2, 1}
	oidOCSPBasic           = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
)

// maxIndexEntries bounds each list of an archive time-stamp's hash index.
const maxIndexEntries = 4096

func oidDER(oid asn1.ObjectIdentifier) ([]byte, error) {
	var b der.Builder
	b.OID(oid)
	return b.Bytes()
}

// decodeSequence reads exactly one SEQUENCE and returns its members.
func decodeSequence(data []byte) ([]der.Element, error) {
	e, err := der.Options{}.Decode(data)
	if err != nil {
		return nil, err
	}
	return sequence(e)
}

func sequence(e der.Element) ([]der.Element, error) {
	if !e.IsUniversal(der.TagSequence) {
		return nil, formatError("a SEQUENCE was expected")
	}
	return e.ChildrenMax(maxIndexEntries)
}

// atsIndex is an ATSHashIndexV3 (EN 319 122-1 section 5.5.2).
type atsIndex struct {
	hash crypto.Hash
	raw  []byte
	// certificates, crls and attributes are the digests listed, in that
	// order.
	lists [3]map[string]bool
}

// readIndex takes the hash index out of an archive time-stamp token.
func readIndex(token []byte, limits policy.Limits) (*atsIndex, error) {
	if len(token) > maxToken {
		return nil, limited("time-stamp token size")
	}
	sd, err := cms.ParseSignedData(token, limits)
	if err != nil {
		return nil, err
	}
	if len(sd.Signers) != 1 {
		return nil, formatError("a time-stamp token has one signer")
	}
	var values [][]byte
	for _, a := range sd.Signers[0].UnsignedAttributes {
		if a.Type.Equal(oidATSHashIndexV3) {
			values = append(values, a.Values...)
		}
	}
	if len(values) != 1 {
		return nil, formatError("an archive time-stamp needs one hash index")
	}
	f, err := decodeSequence(values[0])
	if err != nil {
		return nil, err
	}
	if len(f) != 4 {
		return nil, formatError("malformed hash index")
	}
	algorithm, err := pkix.ParseAlgorithmIdentifier(f[0])
	if err != nil {
		return nil, err
	}
	d, ok := der.DigestByOID(algorithm.Algorithm)
	if !ok || d.Hash == 0 || !d.Hash.Available() {
		return nil, unsupported("hash of the archive time-stamp index")
	}
	x := &atsIndex{hash: d.Hash, raw: values[0]}
	for i := range x.lists {
		entries, err := sequence(f[i+1])
		if err != nil {
			return nil, err
		}
		x.lists[i] = map[string]bool{}
		for _, e := range entries {
			v, err := e.OctetString()
			if err != nil {
				return nil, err
			}
			x.lists[i][string(v)] = true
		}
	}
	return x, nil
}

// cadesDocument is a SignedData and what has been found out about it as a
// whole.
type cadesDocument struct {
	data []byte
	sd   *cms.SignedData
	// content holds the digests of the signed content, nil when the content
	// is detached and was not supplied.
	content map[crypto.Hash][]byte
	// integrity is the outcome of the signature check of each signer. It is
	// not keyed by anything a signer holds: a copy of a SignerInfo with other
	// signed attributes has the same signature value.
	integrity map[*cms.SignerInfo]*cms.SignerResult
	budget    *xmldsig.Budget
	stamps    int
}

func parseCAdES(data []byte, o *VerifyOptions) (*cadesDocument, error) {
	sd, err := cms.ParseSignedData(data, o.Policy.Limits)
	if err != nil {
		return nil, err
	}
	if len(sd.Signers) == 0 {
		return nil, ErrNoSignatures
	}
	max := o.Limits.MaxSignatures
	if max <= 0 {
		max = 64
	}
	if len(sd.Signers) > max {
		return nil, limited("signature count")
	}
	return &cadesDocument{data: data, sd: sd, budget: newBudget(o)}, nil
}

// elements returns the encodings an archive time-stamp of the signer may list:
// certificate choices, revocation information choices, and each value of each
// unsigned attribute behind its type.
func (d *cadesDocument) elements(si *cms.SignerInfo) ([3][][]byte, error) {
	var out [3][][]byte
	for _, c := range d.sd.Certificates {
		out[0] = append(out[0], c.Raw)
	}
	out[0] = append(out[0], d.sd.OtherCertificates...)
	out[1] = d.sd.CRLs
	for _, a := range si.UnsignedAttributes {
		id, err := oidDER(a.Type)
		if err != nil {
			return out, err
		}
		for _, v := range a.Values {
			out[2] = append(out[2], slices.Concat(id, v))
		}
	}
	return out, nil
}

// archiveInput returns the octets an archive time-stamp with the index x is
// computed over (EN 319 122-1 section 5.5.3).
func (d *cadesDocument) archiveInput(si *cms.SignerInfo, x *atsIndex) ([]byte, error) {
	content, ok := d.content[x.hash]
	if !ok {
		return nil, tampered("the content is not at hand")
	}
	contentType, err := oidDER(d.sd.ContentType)
	if err != nil {
		return nil, err
	}
	fields, err := decodeSequence(si.Raw)
	if err != nil {
		return nil, err
	}
	if len(fields) > 0 && fields[len(fields)-1].IsContext(1) {
		fields = fields[:len(fields)-1]
	}
	out := slices.Concat(contentType, content)
	for _, f := range fields {
		out = append(out, f.Raw...)
	}
	out = append(out, x.raw...)
	if err := d.budget.Charge(int64(len(out))); err != nil {
		return nil, limited("digested octets")
	}
	return out, nil
}

// checkIndex refuses a hash index that lists something the message does not
// hold: it was time-stamped with that, and it has been taken away or changed.
func (d *cadesDocument) checkIndex(si *cms.SignerInfo, x *atsIndex) error {
	elements, err := d.elements(si)
	if err != nil {
		return err
	}
	for i, list := range elements {
		missing := len(x.lists[i])
		seen := map[string]bool{}
		for _, e := range list {
			if missing == 0 {
				break
			}
			if err := d.budget.Charge(int64(len(e))); err != nil {
				return limited("digested octets")
			}
			sum := string(digest(x.hash, e))
			if x.lists[i][sum] && !seen[sum] {
				seen[sum] = true
				missing--
			}
		}
		if missing != 0 {
			return tampered("the archive time-stamp lists data the signature does not hold")
		}
	}
	return nil
}

// cadesExam is the examination of one signer.
type cadesExam struct {
	*examination
	doc    *cadesDocument
	si     *cms.SignerInfo
	result *CAdESSignature
}

// collect takes in the certificates and revocation data the message holds.
// What cannot be taken in is noted: see evidence.unread.
func collectCMS(ev *evidence, sd *cms.SignedData) {
	note := func(err error) {
		if err != nil {
			ev.note(err)
		}
	}
	for _, c := range sd.Certificates {
		_, err := ev.addCertificate(c.Raw, true)
		note(err)
	}
	for _, c := range sd.OtherCertificates {
		// The other choices, attribute certificates for one, carry tags.
		if len(c) > 0 && c[0] == 0x30 {
			ev.note(unsupported("a certificate that cannot be read"))
		}
	}
	for _, c := range sd.CRLs {
		note(ev.addRevocationInfo(c))
	}
}

// collectValues takes in the certificate-values and revocation-values
// attributes of a signer.
func (c *cadesExam) collectValues() {
	note := func(err error) {
		if err != nil {
			c.ev.note(err)
		}
	}
	for _, a := range c.si.UnsignedAttributes {
		switch {
		case a.Type.Equal(oidCertificateValues):
			for _, v := range a.Values {
				list, err := decodeSequence(v)
				note(err)
				for _, x := range list {
					_, err := c.ev.addCertificate(x.Raw, true)
					note(err)
				}
			}
		case a.Type.Equal(oidRevocationValues):
			for _, v := range a.Values {
				note(c.revocationValues(v))
			}
		}
	}
}

// revocationValues reads RevocationValues (EN 319 122-1 annex A.1.2.2).
func (c *cadesExam) revocationValues(value []byte) error {
	fields, err := decodeSequence(value)
	if err != nil {
		return err
	}
	for _, f := range fields {
		var add func(der.Element) error
		switch {
		case f.IsContext(0):
			add = func(e der.Element) error { return c.ev.addCRL(e.Raw, true) }
		case f.IsContext(1):
			add = func(e der.Element) error {
				response, err := ocspResponse(e.Raw)
				if err != nil {
					return err
				}
				return c.ev.addOCSP(response, true)
			}
		default:
			return unsupported("revocation values of a kind that is not read")
		}
		inner, err := f.Explicit()
		if err != nil {
			return err
		}
		list, err := sequence(inner)
		if err != nil {
			return err
		}
		for _, e := range list {
			if err := add(e); err != nil {
				c.ev.note(err)
			}
		}
	}
	return nil
}

// ocspResponse wraps a BasicOCSPResponse in the response that carries it (RFC
// 6960 section 4.2.1).
func ocspResponse(basic []byte) ([]byte, error) {
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Enumerated(0)
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.OID(oidOCSPBasic)
				b.OctetString(basic)
			})
		})
	})
	return b.Bytes()
}

// timestamps of a signer, in the order they are reported.
func (c *cadesExam) collectStamps() error {
	limit := c.opts.MaxTimestamps
	if limit <= 0 {
		limit = maxTimestamps
	}
	add := func(s *stamp) error {
		c.doc.stamps++
		if len(c.stamps) >= limit || c.doc.stamps > maxDocumentStamps {
			return limited("time-stamp count")
		}
		c.stamps = append(c.stamps, s)
		return nil
	}
	for _, a := range c.si.SignedAttributes {
		if a.Type.Equal(oidContentTimestamp) {
			for _, v := range a.Values {
				input := func(h crypto.Hash) ([]byte, error) {
					if sum, ok := c.doc.content[h]; ok {
						return sum, nil
					}
					return nil, tampered("the content is not at hand")
				}
				if err := add(cmsStamp(ContentTimestamp, v, input)); err != nil {
					return err
				}
			}
		}
	}
	var archives []*stamp
	indexes := map[*stamp]*atsIndex{}
	for _, a := range c.si.UnsignedAttributes {
		id, err := oidDER(a.Type)
		if err != nil {
			return err
		}
		for _, v := range a.Values {
			var s *stamp
			switch {
			case a.Type.Equal(oidSignatureTimestamp):
				s = cmsStamp(SignatureTimestamp, v, stampedOctets(func() ([]byte, error) { return c.si.Signature, nil }))
			case a.Type.Equal(oidArchiveTimestampV3):
				s = c.archiveStamp(v, indexes)
				archives = append(archives, s)
			case a.Type.Equal(oidArchiveTimestampV2), a.Type.Equal(oidArchiveTimestampOld):
				s = &stamp{kind: ArchiveTimestamp, result: &Timestamp{Kind: ArchiveTimestamp}, read: func() ([]alternative, error) {
					return nil, unsupported("an archive time-stamp of an older form")
				}}
			default:
				continue
			}
			s.attribute = [][]byte{id, v}
			if err := add(s); err != nil {
				return err
			}
		}
	}
	// An archive time-stamp is later than those it lists.
	for _, s := range archives {
		for _, o := range archives {
			if o != s && s.covers(o) {
				s.rank++
			}
		}
	}
	return nil
}

func cmsStamp(kind TimestampKind, token []byte, input stamped) *stamp {
	return &stamp{kind: kind, result: &Timestamp{Kind: kind}, read: func() ([]alternative, error) {
		return []alternative{{der: token, input: input}}, nil
	}}
}

func (c *cadesExam) archiveStamp(token []byte, indexes map[*stamp]*atsIndex) *stamp {
	index := sync.OnceValues(func() (*atsIndex, error) {
		return readIndex(token, c.opts.Policy.Limits)
	})
	s := &stamp{kind: ArchiveTimestamp, result: &Timestamp{Kind: ArchiveTimestamp}}
	s.read = func() ([]alternative, error) {
		x, err := index()
		if err != nil {
			return nil, err
		}
		if c.out.Integrity != Passed {
			return nil, tampered("the signature does not verify")
		}
		if err := c.doc.checkIndex(c.si, x); err != nil {
			return nil, err
		}
		input := func() ([]byte, error) { return c.doc.archiveInput(c.si, x) }
		return []alternative{{der: token, input: stampedOctets(input)}}, nil
	}
	// EN 319 102-1 section 5.2.8: the constraints apply to the hash of the
	// index as to any other. An index made with MD5 is not read at all, whatever
	// the policy allows of old signatures: package der names no such digest.
	s.check = func(proof time.Time) error {
		x, err := index()
		if err != nil {
			return err
		}
		d := c.opts.Policy.Check(policy.HashAlgorithm(x.hash), policy.UseVerify, proof)
		s.result.Warnings = nil
		if d.Verdict == policy.Flagged {
			s.result.Warnings = []policy.Decision{d}
		}
		return d.Err()
	}
	s.covers = func(o *stamp) bool {
		x, err := index()
		switch {
		case err != nil:
			return false
		case o.kind == ContentTimestamp:
			// It is a signed attribute, and so part of what is stamped.
			return true
		case o.attribute == nil:
			return false
		}
		return x.lists[2][string(digest(x.hash, bytes.Join(o.attribute, nil)))]
	}
	return s
}

// properties reads what the signed attributes claim.
func (c *cadesExam) properties() {
	if t, ok := c.si.SigningTime(); ok {
		c.out.SigningTime = t
	}
	for _, a := range c.si.SignedAttributes {
		for _, v := range a.Values {
			switch {
			case a.Type.Equal(oidCommitmentType):
				if f, err := decodeSequence(v); err == nil && len(f) > 0 {
					if id, err := f[0].OID(); err == nil {
						c.out.CommitmentTypes = append(c.out.CommitmentTypes, id.String())
						continue
					}
				}
				c.fail(TotalFailed, FormatFailure, formatError("malformed commitment type"))
			case a.Type.Equal(oidSignaturePolicy):
				e, err := der.Options{}.Decode(v)
				if err == nil && e.IsUniversal(der.TagNull) {
					c.out.SignaturePolicyImplied = true
					continue
				}
				if err == nil {
					if f, err := sequence(e); err == nil && len(f) > 0 {
						if id, err := f[0].OID(); err == nil {
							c.out.SignaturePolicyID = id.String()
							continue
						}
					}
				}
				c.fail(TotalFailed, FormatFailure, formatError("malformed signature policy identifier"))
			}
		}
	}
}

// CAdESSignature is what was found out about one signer of a CMS signature.
type CAdESSignature struct {
	Outcome
	// Signer is the SignerInfo, with all its attributes.
	Signer *cms.SignerInfo
}

// CAdESResult is the outcome of verifying a CMS signature.
type CAdESResult struct {
	// ContentType is the type of the signed content.
	ContentType asn1.ObjectIdentifier
	Detached    bool
	// Content is what an attached signature holds. It is nil unless the
	// integrity of every signature passed.
	Content []byte
	// Signatures has one entry for each signer, in message order.
	Signatures []*CAdESSignature
}

// Report returns the outcome as an ETSI TS 119 102-2 validation report; see
// [XAdESResult.Report].
func (r *CAdESResult) Report() ([]byte, error) {
	var all []*Outcome
	if r != nil {
		for _, s := range r.Signatures {
			all = append(all, &s.Outcome)
		}
	}
	return report(all)
}

func newBudget(o *VerifyOptions) *xmldsig.Budget { return xmldsig.NewBudget(o.Limits) }
