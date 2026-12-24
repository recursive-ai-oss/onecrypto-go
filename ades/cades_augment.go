package ades

// Raising CAdES signatures to a level (EN 319 122-1 sections 5.3 to 5.5).

import (
	"bytes"
	"context"
	"crypto"
	"encoding/asn1"
	"slices"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

type cadesAugmenter struct {
	ctx    context.Context
	opts   AugmentOptions
	verify VerifyOptions
	given  *evidence
	doc    *cadesDocument
}

// AugmentCAdES raises every signature of a CMS SignedData to a level and
// returns the new message. Only unsigned attributes, certificates and
// revocation data are added. A signature that already has the level is left as
// it is. opts.Content is the content of a detached signature; for a signature
// that holds its own it must be nil, as for [VerifyCAdES].
//
// Each signature must be sound and, for LevelLT and above, its certificate and
// those of the time-stamps must chain to a root with revocation data for each.
// When the level cannot be reached the error says so, matching
// [ErrValidationData] when data is missing, and nothing is returned.
// opts.SignatureID and opts.CanonicalizationMethod are of XML signatures and
// do not apply.
func AugmentCAdES(ctx context.Context, message []byte, level Level, opts *AugmentOptions) ([]byte, error) {
	a := &cadesAugmenter{ctx: ctx}
	if opts != nil {
		a.opts = *opts
	}
	a.reset()
	if a.opts.TimestampHash == 0 {
		a.opts.TimestampHash = crypto.SHA256
	}
	if level < LevelT || level > LevelLTA {
		return nil, unsupported("signatures are raised to B-T, B-LT or B-LTA")
	}
	if level > LevelT && !a.verify.hasRoots() && a.verify.TrustedLists == nil {
		return nil, ErrValidationData
	}
	if _, err := hashOID(a.opts.TimestampHash); err != nil {
		return nil, err
	}
	given, err := callerEvidence(&a.verify)
	if err != nil {
		return nil, err
	}
	a.given = given
	if a.doc, err = parseCAdES(message, &a.verify); err != nil {
		return nil, err
	}
	var content *bytes.Reader
	if a.doc.sd.Detached {
		if a.opts.Content == nil {
			return nil, formatError("the content of a detached signature is needed to augment it")
		}
		content = bytes.NewReader(a.opts.Content)
		err = a.doc.verifyIntegrity(content, &a.verify, given, a.opts.TimestampHash)
	} else {
		if a.opts.Content != nil {
			return nil, formatError("content was supplied for a signature that holds its own")
		}
		err = a.doc.verifyIntegrity(nil, &a.verify, given, a.opts.TimestampHash)
	}
	if err != nil {
		return nil, err
	}
	// Signers may change places as the message grows; their signature values
	// do not.
	var values [][]byte
	for _, si := range a.doc.sd.Signers {
		if slices.ContainsFunc(values, func(v []byte) bool { return bytes.Equal(v, si.Signature) }) {
			return nil, formatError("two signers have the same signature value")
		}
		values = append(values, si.Signature)
	}
	for _, v := range values {
		if err := a.raise(level, v); err != nil {
			return nil, err
		}
	}
	return a.doc.data, nil
}

// reset takes the verification options afresh, which moves the clock along
// when the caller fixed none.
func (a *cadesAugmenter) reset() {
	a.verify = a.opts.Validation.clone()
	a.verify.AllowUnknownRevocation = false
	// What is added must hold from what the signature carries.
	a.verify.Process, a.verify.Proofs = ProcessAutomatic, nil
}

func (a *cadesAugmenter) index(value []byte) (int, error) {
	for i, si := range a.doc.sd.Signers {
		if bytes.Equal(si.Signature, value) {
			return i, nil
		}
	}
	return 0, formatError("a signer is gone from the message")
}

// examine verifies the signer with the signature value, as the message is now.
func (a *cadesAugmenter) examine(value []byte) (*cadesExam, int, error) {
	i, err := a.index(value)
	if err != nil {
		return nil, 0, err
	}
	if a.opts.Validation.Time.IsZero() {
		a.reset()
	}
	o := a.verify
	o.budget = validate.NewBudget(0, 0)
	a.doc.stamps = 0
	c, err := a.doc.examine(a.doc.sd.Signers[i], &o, a.given)
	return c, i, err
}

// replace makes the grown message the one worked on.
func (a *cadesAugmenter) replace(message []byte) error {
	d, err := parseCAdES(message, &a.verify)
	if err != nil {
		return err
	}
	// The signature values are distinct, and nothing that was verified
	// changes as the message grows.
	d.content, d.integrity = a.doc.content, map[*cms.SignerInfo]*cms.SignerResult{}
	for old, r := range a.doc.integrity {
		for _, si := range d.sd.Signers {
			if bytes.Equal(si.Signature, old.Signature) {
				d.integrity[si] = r
			}
		}
	}
	a.doc = d
	return nil
}

func (a *cadesAugmenter) add(add cms.Additions) error {
	message, err := cms.Augment(a.doc.data, add, a.verify.Policy.Limits)
	if err != nil {
		return err
	}
	return a.replace(message)
}

func (a *cadesAugmenter) raise(level Level, value []byte) error {
	c, i, err := a.examine(value)
	if err != nil {
		return err
	}
	if c.out.Integrity != Passed || c.out.SigningCertificate != Passed || c.out.Indication == TotalFailed {
		if c.err != nil {
			return &VerifyError{i, c.out.Indication, c.out.SubIndication, c.err}
		}
		return unsupported("not a CAdES signature: no signed reference to the certificate")
	}
	stamped := len(c.passed(SignatureTimestamp)) > 0
	if level == LevelT {
		// Without trust anchors a time-stamp that is there cannot be judged;
		// one more does no harm to the signature.
		if stamped {
			return nil
		}
		return a.stamp(SignatureTimestamp, level, value)
	}
	if !stamped {
		if err := a.stamp(SignatureTimestamp, level, value); err != nil {
			return err
		}
	}
	if err := a.addValidationData(value); err != nil {
		return err
	}
	if level == LevelLTA {
		if c, _, err = a.examine(value); err != nil {
			return err
		}
		if a.opts.Renew || len(c.passed(ArchiveTimestamp)) == 0 {
			if err := a.stamp(ArchiveTimestamp, level, value); err != nil {
				return err
			}
			if err := a.addValidationData(value); err != nil {
				return err
			}
		}
	}
	if c, _, err = a.examine(value); err != nil {
		return err
	}
	if c.out.Level < level {
		return c.shortOfData()
	}
	return nil
}

// newIndex lists, for a new archive time-stamp of the signer, everything the
// message holds.
func (a *cadesAugmenter) newIndex(si *cms.SignerInfo) (*atsIndex, error) {
	hash := a.opts.TimestampHash
	oid, err := hashOID(hash)
	if err != nil {
		return nil, err
	}
	elements, err := a.doc.elements(si)
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) { b.OID(oid) })
		for _, list := range elements {
			b.Sequence(func(b *der.Builder) {
				for _, e := range list {
					b.OctetString(digest(hash, e))
				}
			})
		}
	})
	raw, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	for _, list := range elements {
		if len(list) > maxIndexEntries {
			return nil, limited("archive time-stamp index")
		}
	}
	return &atsIndex{hash: hash, raw: raw}, nil
}

// stamp obtains a time-stamp, checks it and adds it.
func (a *cadesAugmenter) stamp(kind TimestampKind, level Level, value []byte) error {
	if a.opts.Timestamper == nil {
		return ErrValidationData
	}
	i, err := a.index(value)
	if err != nil {
		return err
	}
	si := a.doc.sd.Signers[i]
	attribute := oidSignatureTimestamp
	input := si.Signature
	var index *atsIndex
	if kind == ArchiveTimestamp {
		attribute = oidArchiveTimestampV3
		if index, err = a.newIndex(si); err != nil {
			return err
		}
		if input, err = a.doc.archiveInput(si, index); err != nil {
			return err
		}
	}
	hash := a.opts.TimestampHash
	token, err := a.opts.Timestamper.Timestamp(a.ctx, hash, digest(hash, input))
	if err != nil {
		return err
	}
	// The authority's clock is read now, after it answered.
	c, _, err := a.examine(value)
	if err != nil {
		return err
	}
	t, err := c.val.token(token, stampedOctets(func() ([]byte, error) { return input, nil }), c.opts.Time)
	if err != nil {
		return err
	}
	if c.opts.hasRoots() || c.opts.TrustedLists != nil {
		p := c.val.path(t.signer, pathQuery{at: c.opts.Time, purpose: forTimestamping})
		switch {
		case p.status != ChainTrusted || p.revocation == RevocationRevoked:
			return p.err
		case level > LevelT && p.revocation != RevocationGood:
			return c.shortOfData()
		}
	}
	if index != nil {
		token, err = cms.Augment(token, cms.Additions{
			UnsignedAttributes: []cms.Attribute{{Type: oidATSHashIndexV3, Values: [][]byte{index.raw}}},
		}, a.verify.Policy.Limits)
		if err != nil {
			return err
		}
	}
	return a.add(cms.Additions{SignerIndex: i, UnsignedAttributes: []cms.Attribute{{Type: attribute, Values: [][]byte{token}}}})
}

// addValidationData puts into the message what is missing to verify the
// signer's certificate and those of its time-stamps from the trust anchors
// alone.
func (a *cadesAugmenter) addValidationData(value []byte) error {
	c, i, err := a.examine(value)
	if err != nil {
		return err
	}
	m, err := c.validationData(i)
	if err != nil {
		return err
	}
	certs := slices.Concat(m.certs, m.stampCerts)
	crls := slices.Concat(m.crls, m.stampCRLs)
	ocsps := slices.Concat(m.ocsps, m.stampOCSPs)

	// What the message holds already is not repeated.
	held := &cadesExam{examination: &examination{ev: &evidence{}}, si: a.doc.sd.Signers[i]}
	collectCMS(held.ev, a.doc.sd)
	held.collectValues()
	has := func(t asn1.ObjectIdentifier) bool {
		_, ok := held.si.UnsignedAttribute(t)
		return ok
	}
	seen := map[string]bool{}
	for _, x := range held.ev.certs {
		// Certificates inside OCSP responses count as present.
		seen["c"+string(x.raw)] = true
	}
	for _, x := range held.ev.crls {
		seen["r"+string(x.raw)] = true
	}
	for _, x := range held.ev.ocsps {
		seen["o"+string(x.raw)] = true
	}
	missing := func(key string) bool { return !seen[key] }
	needed := slices.ContainsFunc(certs, func(x *certificate) bool { return missing("c" + string(x.raw)) }) ||
		slices.ContainsFunc(crls, func(x *crlItem) bool { return missing("r" + string(x.raw)) }) ||
		slices.ContainsFunc(ocsps, func(x *ocspItem) bool { return missing("o" + string(x.raw)) })
	if !needed {
		return nil
	}

	if a.opts.ValidationAttributes && !has(oidCertificateValues) && !has(oidRevocationValues) {
		values, err := validationAttributes(certs, crls, ocsps)
		if err != nil {
			return err
		}
		return a.add(cms.Additions{SignerIndex: i, UnsignedAttributes: values})
	}
	var add cms.Additions
	for _, x := range certs {
		if missing("c" + string(x.raw)) {
			if x.x == nil {
				return unsupported("a certificate of the path cannot be carried")
			}
			seen["c"+string(x.raw)] = true
			add.Certificates = append(add.Certificates, x.x)
		}
	}
	for _, x := range crls {
		if missing("r" + string(x.raw)) {
			seen["r"+string(x.raw)] = true
			add.CRLs = append(add.CRLs, x.raw)
		}
	}
	for _, x := range ocsps {
		if missing("o" + string(x.raw)) {
			seen["o"+string(x.raw)] = true
			add.OCSPResponses = append(add.OCSPResponses, x.raw)
		}
	}
	return a.add(add)
}

// validationAttributes returns certificate-values and revocation-values (EN
// 319 122-1 annex A.1.2).
func validationAttributes(certs []*certificate, crls []*crlItem, ocsps []*ocspItem) ([]cms.Attribute, error) {
	seen := map[string]bool{}
	unique := func(raw []byte) bool {
		if seen[string(raw)] {
			return false
		}
		seen[string(raw)] = true
		return true
	}
	var certificates, lists, responses [][]byte
	for _, x := range certs {
		if unique(x.raw) {
			certificates = append(certificates, x.raw)
		}
	}
	for _, x := range crls {
		if unique(x.raw) {
			lists = append(lists, x.raw)
		}
	}
	for _, x := range ocsps {
		if unique(x.raw) {
			responses = append(responses, x.basic.Raw)
		}
	}
	all := func(b *der.Builder, list [][]byte) {
		b.Sequence(func(b *der.Builder) {
			for _, e := range list {
				b.Raw(e)
			}
		})
	}
	var c, r der.Builder
	all(&c, certificates)
	r.Sequence(func(b *der.Builder) {
		if len(lists) > 0 {
			b.Explicit(0, func(b *der.Builder) { all(b, lists) })
		}
		if len(responses) > 0 {
			b.Explicit(1, func(b *der.Builder) { all(b, responses) })
		}
	})
	certValues, err := c.Bytes()
	if err != nil {
		return nil, err
	}
	revValues, err := r.Bytes()
	if err != nil {
		return nil, err
	}
	return []cms.Attribute{
		{Type: oidCertificateValues, Values: [][]byte{certValues}},
		{Type: oidRevocationValues, Values: [][]byte{revValues}},
	}, nil
}
