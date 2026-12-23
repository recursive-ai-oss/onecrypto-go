package ades

// This file holds the part of the validation that is the same for every
// signature format: time-stamps and what they prove, the signer's path, the
// level reached and the qualification.

import (
	"cmp"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/ades/trustlist"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

// Outcome is what was found out about one signature, whatever its format.
type Outcome struct {
	Indication    Indication
	SubIndication SubIndication
	// Err is a *VerifyError when Indication is not TotalPassed.
	Err error
	// Level is the level the signature reaches: LevelNone without the signed
	// certificate reference and what else the format asks of a baseline
	// signature, and above LevelB only with time-stamps that passed.
	Level Level

	// Integrity: the signature value and what it signs.
	Integrity Check
	// SigningCertificate: the signed reference to the signer's certificate
	// names the certificate whose key made the signature.
	SigningCertificate Check
	// Certificate is the signer's, nil when not found or when crypto/x509
	// cannot read it, which PKIXCertificate then still holds.
	Certificate     *x509.Certificate
	PKIXCertificate *pkix.Certificate
	Chain           ChainStatus
	// Chains holds the verified path, leaf first, when crypto/x509 can read
	// all of it. PKIXChain holds it whatever its keys.
	Chains     [][]*x509.Certificate
	PKIXChain  []*pkix.Certificate
	Revocation RevocationStatus
	Timestamps []*Timestamp
	// BestSignatureTime is the earliest time the signature is proven to have
	// existed at, by a time-stamp that passed or a proof of the caller, and
	// otherwise the time of verification.
	BestSignatureTime time.Time
	// Qualification is set when VerifyOptions.TrustedLists is.
	Qualification Qualification

	// What the signed properties say. All are the signer's own claims, and
	// are empty unless the properties are signed and Integrity passed.
	SigningTime            time.Time
	CommitmentTypes        []string
	ClaimedRoles           []string
	SignaturePolicyID      string
	SignaturePolicyImplied bool

	// For the report.
	id             string
	validationTime time.Time
	providedProof  bool
	value          []byte
}

// maxDocumentStamps is the most time-stamps judged for one document, over all
// its signatures.
const maxDocumentStamps = 256

// examination is the state of the verification of one signature, which
// augmentation goes on to use.
type examination struct {
	opts   *VerifyOptions
	ev     *evidence
	val    validator
	signer *certificate
	out    *Outcome
	err    error // the detail behind out.SubIndication

	// baseline is set when the signature has what its format asks of level
	// B-B.
	baseline bool
	// documentStamp is set when what is examined is itself a time-stamp of a
	// PDF file, whose signer is an authority.
	documentStamp bool
	// documentStampsMakeT is set for PAdES, where a document time-stamp does
	// the work of a signature time-stamp (EN 319 142-1 section 6.3).
	documentStampsMakeT bool
	// weak are the hash functions of the signature that the policy no longer
	// accepts without remark.
	weak []policy.Algorithm

	stamps []*stamp
}

// alternative is one token of a time-stamp container and the octets it should
// be over.
type alternative struct {
	der   []byte
	input stamped
	err   error
}

// stamp is one time-stamp container of a signature.
type stamp struct {
	kind TimestampKind
	// read returns the tokens of the container. Several are alternatives.
	read func() ([]alternative, error)
	// check, when set, puts to the policy what the container relies on
	// besides its token, at the time the container is proven at.
	check func(proof time.Time) error
	// covers reports whether an archive or document time-stamp is over another
	// time-stamp of the signature. rank is larger for a later one.
	covers func(*stamp) bool
	rank   int
	// position is where an XAdES container is among the unsigned properties.
	position int
	// attribute is the encoding a CAdES archive time-stamp lists the
	// container by.
	attribute [][]byte

	token *token
	der   []byte
	// intact is set when a token of the container has a sound signature over
	// the right octets, whether or not its authority is trusted.
	intact bool
	result *Timestamp
}

func newExamination(o *VerifyOptions, given *evidence, out *Outcome) *examination {
	out.BestSignatureTime, out.validationTime = o.Time, o.Time
	c := &examination{opts: o, ev: given.clone(), out: out}
	c.val = newValidator(o, c.ev)
	return c
}

// fail records the first reason against the signature. A failure outweighs
// anything indeterminate recorded before it.
func (c *examination) fail(i Indication, sub SubIndication, err error) {
	if c.out.SubIndication == "" || i == TotalFailed && c.out.Indication != TotalFailed {
		c.out.Indication, c.out.SubIndication, c.err = i, sub, err
	} else if unchecked(c.err) && err != nil && !unchecked(err) {
		// The indication stays, but the error must not say that the
		// revocation status is all that is wrong.
		c.err = err
	}
}

// unchecked reports whether err says that a revocation status is all that is
// missing.
func unchecked(err error) bool { return errors.Is(err, validate.ErrRevocationUnknown) }

// noSignatures is the error for a file or container without a signature, which
// still says what failed besides. A status that was merely not checked is not
// added: something else is wrong.
func noSignatures(other error) error {
	if unchecked(other) {
		return ErrNoSignatures
	}
	return errors.Join(ErrNoSignatures, other)
}

// first keeps the error of a verification of several signatures: the first one,
// except that one which only misses a revocation status gives way to any
// other.
func first(kept, next error) error {
	if kept == nil || unchecked(kept) && next != nil && !unchecked(next) {
		return next
	}
	return kept
}

// finish settles the indication once everything has been looked at.
func (c *examination) finish() {
	if c.out.SubIndication == "" {
		c.out.Indication = TotalPassed
	}
	c.qualify()
}

// verdict returns the error of signature i, and sets it on the outcome. It is
// nil for a signature that passed.
func (c *examination) verdict(i int) error {
	if c.out.Indication == TotalPassed {
		return nil
	}
	e := &VerifyError{i, c.out.Indication, c.out.SubIndication, c.err}
	c.out.Err = e
	return e
}

// qualify says what the signature is under the Trusted Lists.
func (c *examination) qualify() {
	lists := c.opts.TrustedLists
	switch {
	case lists == nil:
	case c.out.Indication == TotalFailed:
		c.out.Qualification = QualificationNotValid
	case c.out.Indication != TotalPassed || c.signer == nil || c.out.Revocation != RevocationGood:
		// TS 119 615 builds on a validation that checked revocation, which
		// AllowUnknownRevocation does without.
		c.out.Qualification = QualificationIndeterminate
	default:
		var intermediates []*pkix.Certificate
		for _, x := range c.ev.certs {
			intermediates = append(intermediates, x.full)
		}
		q := lists.Qualify(c.signer.full, c.out.BestSignatureTime, intermediates)
		c.out.Qualification = qualificationOf(q)
	}
}

func qualificationOf(q trustlist.Qualification) Qualification {
	seal := q.Type == trustlist.TypeESeal
	status := q.ESignature
	if seal {
		status = q.ESeal
	}
	switch {
	case status == trustlist.Indeterminate:
		return QualificationIndeterminate
	case status == trustlist.Qualified && q.QSCD && seal:
		return QESeal
	case status == trustlist.Qualified && q.QSCD:
		return QES
	case status == trustlist.Qualified && seal:
		return AdESealQC
	case status == trustlist.Qualified:
		return AdESQC
	case seal:
		return AdESeal
	}
	return AdES
}

// constraints applies what the caller requires of the signed properties.
func (c *examination) constraints() {
	if c.opts.RequireSigningTime && c.out.SigningTime.IsZero() {
		c.fail(Indeterminate, SigConstraintsFailure, refused("no signed signing time"))
	}
	if id := c.out.SignaturePolicyID; id != "" && c.opts.KnownPolicies != nil && !slices.Contains(c.opts.KnownPolicies, id) {
		c.fail(Indeterminate, SignaturePolicyNotAvailable, refused("the signature policy of the signature is not one the caller holds"))
	}
}

// reliable applies the cryptographic constraints at the best signature time
// (EN 319 102-1 section 5.2.8): a hash function that was broken by then, as
// SHA-1 is, cannot be relied on (ETSI TS 119 312).
func (c *examination) reliable() {
	for _, a := range c.weak {
		if d := c.opts.Policy.Check(a, policy.UseVerify, c.out.BestSignatureTime); d.Verdict != policy.Accepted {
			c.fail(Indeterminate, CryptoConstraintsFailure, refused(string(a)+" is not relied on at the time the signature is proven at"))
		}
	}
}

// noteWeak records an algorithm that was accepted with a remark.
func (c *examination) noteWeak(warnings []policy.Decision) {
	for _, w := range warnings {
		if (w.Algorithm == policy.SHA1 || w.Algorithm == policy.MD5) && !slices.Contains(c.weak, w.Algorithm) {
			c.weak = append(c.weak, w.Algorithm)
		}
	}
}

// readStamp checks one container: a token in it over the right data, signed by
// an authority trusted at proof, the earliest later time that is itself
// proven.
func (c *examination) readStamp(s *stamp, proof time.Time) error {
	tokens, err := s.read()
	if err != nil {
		return err
	}
	if s.check != nil {
		if err := s.check(proof); err != nil {
			return err
		}
	}
	if len(tokens) == 0 {
		return unsupported("no encapsulated time-stamp")
	}
	if len(tokens) > 4 {
		return limited("time-stamp token count")
	}
	// Several tokens are alternatives over the same data: one is enough.
	var first error
	for _, t := range tokens {
		err := t.err
		if err == nil {
			err = c.readToken(s, t, proof)
		}
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	return first
}

func (c *examination) readToken(s *stamp, a alternative, proof time.Time) error {
	token, err := c.val.token(a.der, a.input, proof)
	if token != nil {
		s.result.Time, s.result.Certificate, s.result.PKIXCertificate = token.time, token.signer.x, token.signer.full
	}
	if err != nil {
		return err
	}
	s.intact = true
	if token.time.After(proof.Add(c.opts.skew())) {
		return refused("the time-stamp is later than a time that covers it")
	}
	if err := c.trusted(token, proof); err != nil {
		return err
	}
	s.token, s.der = token, a.der
	return nil
}

// trusted judges the authority of a token at the proven time.
func (c *examination) trusted(t *token, proof time.Time) error {
	p := c.val.path(t.signer, pathQuery{at: proof, purpose: forTimestamping})
	if p.status != ChainTrusted || !c.accepts(p) {
		return p.err
	}
	return nil
}

// accepts reports whether the revocation status of a path will do.
func (c *examination) accepts(p pathResult) bool {
	return p.revocation == RevocationGood ||
		p.revocation == RevocationUnknown && (c.opts.AllowUnknownRevocation || !p.lacking) && !p.curtailed
}

// shortOfData is ErrValidationData, with what was there and not taken in.
func (c *examination) shortOfData() error {
	if c.ev.unread != nil {
		return fmt.Errorf("%w: data the signature carries could not be read: %w", ErrValidationData, c.ev.unread)
	}
	return ErrValidationData
}

// stampOrder is the order time-stamps are judged in: those that date others
// first, the latest of them first.
var stampOrder = []TimestampKind{DocumentTimestamp, ArchiveTimestamp, SignatureTimestamp, ContentTimestamp}

// timestamps checks the time-stamps, so that each archive or document
// time-stamp that holds dates what it covers, and nothing else.
func (c *examination) timestamps() {
	process := c.opts.Process
	if process != ProcessBasic {
		for _, t := range c.opts.Proofs {
			if t.Before(c.out.BestSignatureTime) {
				c.out.BestSignatureTime, c.out.providedProof = t, true
			}
		}
	}
	order := slices.Clone(c.stamps)
	slices.SortStableFunc(order, func(a, b *stamp) int { return cmp.Compare(a.rank, b.rank) })
	for _, kind := range stampOrder {
		long := kind == ArchiveTimestamp || kind == DocumentTimestamp
		if process == ProcessBasic || process == ProcessWithTime && long {
			continue
		}
		for _, s := range slices.Backward(order) {
			if s.kind != kind {
				continue
			}
			if err := c.readStamp(s, c.proofFor(s)); err != nil {
				s.result.Status, s.result.Err = Failed, err
				continue
			}
			s.result.Status = Passed
			// A time-stamp over the content alone says nothing about when
			// the signature was made.
			if kind != ContentTimestamp && s.token.time.Before(c.out.BestSignatureTime) {
				c.out.BestSignatureTime, c.out.providedProof = s.token.time, false
			}
		}
	}
	for _, s := range c.stamps {
		c.out.Timestamps = append(c.out.Timestamps, s.result)
	}
}

// proofFor returns the earliest time s is proven to have existed at: that of
// the passed archive and document time-stamps that are over it (EN 319 102-1
// section 5.6.2.3), and otherwise the time of verification.
func (c *examination) proofFor(s *stamp) time.Time {
	proof := c.opts.Time
	for _, a := range c.stamps {
		if a != s && a.result.Status == Passed && a.covers != nil && a.token.time.Before(proof) && a.covers(s) {
			proof = a.token.time
		}
	}
	return proof
}

// certificate judges the signer's path at the best signature time.
func (c *examination) certificate() {
	if c.signer == nil {
		return
	}
	p := c.val.path(c.signer, pathQuery{at: c.out.BestSignatureTime, purpose: forSigning})
	c.out.Chain, c.out.Revocation = p.status, p.revocation
	if p.status != ChainTrusted {
		c.fail(Indeterminate, p.sub, p.err)
		return
	}
	if p.x509Chain != nil {
		c.out.Chains = [][]*x509.Certificate{p.x509Chain}
	}
	c.out.PKIXChain = p.pkixChain()
	if !c.accepts(p) {
		if p.revocation == RevocationUnknown {
			c.out.Chain, c.out.Chains, c.out.PKIXChain = ChainRevocationUnknown, nil, nil
		}
		c.fail(Indeterminate, p.sub, p.err)
	}
}

func (c *examination) passed(kinds ...TimestampKind) []*stamp {
	var out []*stamp
	for _, s := range c.stamps {
		if slices.Contains(kinds, s.kind) && s.result.Status == Passed {
			out = append(out, s)
		}
	}
	return out
}

func (c *examination) level() {
	if !c.baseline {
		return
	}
	c.out.Level = LevelB
	if len(c.passed(SignatureTimestamp)) == 0 && (!c.documentStampsMakeT || len(c.passed(DocumentTimestamp)) == 0) {
		return
	}
	c.out.Level = LevelT
	if !c.carriesValidationData() {
		return
	}
	c.out.Level = LevelLT
	if len(c.passed(ArchiveTimestamp, DocumentTimestamp)) > 0 {
		c.out.Level = LevelLTA
	}
}

// carriesValidationData reports whether the signature itself holds revocation
// data for the signer's path and those of its signature time-stamps.
func (c *examination) carriesValidationData() bool {
	held := func(leaf *certificate, use purpose, at time.Time) bool {
		p := c.val.path(leaf, pathQuery{at: at, purpose: use, embedded: true})
		return p.status == ChainTrusted && p.revocation != RevocationUnknown
	}
	if c.signer == nil || !held(c.signer, forSigning, c.out.BestSignatureTime) {
		return false
	}
	return !slices.ContainsFunc(c.passed(SignatureTimestamp), func(s *stamp) bool {
		return !held(s.token.signer, forTimestamping, s.token.time)
	})
}

// validationMaterial is what it takes to verify a signature and its
// time-stamps from the trust anchors alone, the signer's apart from that of the
// time-stamping authorities.
type validationMaterial struct {
	certs, stampCerts []*certificate
	crls, stampCRLs   []*crlItem
	ocsps, stampOCSPs []*ocspItem
}

// validationData gathers the material of signature index, and fails when a
// path does not hold or revocation data is missing.
func (c *examination) validationData(index int) (validationMaterial, error) {
	var m validationMaterial
	judge := func(leaf *certificate, q pathQuery) (pathResult, error) {
		p := c.val.path(leaf, q)
		switch {
		case p.status != ChainTrusted || p.revocation == RevocationRevoked:
			return p, &VerifyError{index, Indeterminate, p.sub, p.err}
		case p.revocation != RevocationGood:
			return p, c.shortOfData()
		}
		return p, nil
	}
	if c.signer == nil {
		return m, ErrValidationData
	}
	// The signer of a document time-stamp is judged with its token below.
	if !c.documentStamp {
		p, err := judge(c.signer, pathQuery{at: c.out.BestSignatureTime, purpose: forSigning})
		if err != nil {
			return m, err
		}
		m.certs, m.crls, m.ocsps = slices.Concat(p.chain, p.signers), p.crls, p.ocsps
	}
	for _, s := range c.stamps {
		if s.result.Status != Passed {
			continue
		}
		p, err := judge(s.token.signer, pathQuery{at: s.token.time, purpose: forTimestamping})
		if err != nil {
			return m, err
		}
		m.stampCerts = append(append(m.stampCerts, p.chain...), p.signers...)
		m.stampCRLs = append(m.stampCRLs, p.crls...)
		m.stampOCSPs = append(m.stampOCSPs, p.ocsps...)
	}
	return m, nil
}
