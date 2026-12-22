package ades

import (
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"slices"
	"sync"
	"time"

	"recursiveai.org/go/onecrypto/ades/trustlist"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// TimestampKind says what a time-stamp is over.
type TimestampKind uint8

// The kinds of time-stamp.
const (
	// SignatureTimestamp is over the signature value (level B-T).
	SignatureTimestamp TimestampKind = iota + 1
	// ArchiveTimestamp is over the whole signature and what it signs (level
	// B-LTA).
	ArchiveTimestamp
)

// String returns "signature" or "archive".
func (k TimestampKind) String() string {
	switch k {
	case SignatureTimestamp:
		return "signature"
	case ArchiveTimestamp:
		return "archive"
	}
	return "unknown"
}

// Timestamp is what was found out about one time-stamp.
type Timestamp struct {
	Kind TimestampKind
	// NotChecked when the validation process does not use it. Passed when the
	// token is over the right data, its signature verifies and
	// its authority is trusted and not known to be revoked. Only then is Time
	// proof of anything.
	Status Check
	// Error says why Status is Failed.
	Error error
	// Time is the time the token states.
	Time time.Time
	// Certificate is that of the authority, when the token could be read.
	Certificate *x509.Certificate
}

// XAdESSignature is what was found out about one signature.
type XAdESSignature struct {
	// Element is the Signature element and ID its Id.
	Element xmldsig.Element
	ID      string

	Indication    Indication
	SubIndication SubIndication
	// Error is a *VerifyError when Indication is not TotalPassed.
	Error error
	// Level is the level the signature reaches: LevelNone without the signed
	// signing time and certificate, and above LevelB only with time-stamps
	// that passed.
	Level Level

	// Integrity: the signature value and every reference of SignedInfo.
	Integrity Check
	// SigningCertificate: the signed reference to the signer's certificate
	// names the certificate whose key made the signature.
	SigningCertificate Check
	// Certificate is the signer's, nil when not found or when crypto/x509
	// cannot read it, which PKIXCertificate then still holds.
	Certificate     *x509.Certificate
	PKIXCertificate *pkix.Certificate
	Chain           ChainStatus
	// Chains holds the verified path, leaf first.
	Chains     [][]*x509.Certificate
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

	// Signature is the XML signature underneath, with its references. It is
	// nil when the signature could not be checked at all.
	Signature *xmldsig.Signature

	// For the report.
	validationTime time.Time
	providedProof  bool
}

// Covers reports whether the signature signs the element with all its content,
// as [xmldsig.Signature.Covers] does. It is false for every element when the
// signature is TotalFailed or its integrity did not pass. It says nothing
// about who signed.
func (s *XAdESSignature) Covers(e xmldsig.Element) bool {
	return s != nil && s.Integrity == Passed && s.Indication != TotalFailed && s.Signature.Covers(e)
}

// XAdESResult is the outcome of verifying a document.
type XAdESResult struct {
	// Document is the parsed document the elements of the result belong to.
	Document   *xmldsig.Document
	Signatures []*XAdESSignature
}

// VerifyXAdES verifies every signature of an XML document, leaving out those
// inside another signature, such as counter-signatures.
//
// The error is nil only when there is at least one signature and each is
// TotalPassed. The result is returned with the error whenever signatures were
// looked at; judge each one by its own fields. What a passed signature signs
// is found through [XAdESSignature.Covers] and the references of its
// Signature, never by searching the document.
func VerifyXAdES(data []byte, opts *VerifyOptions) (*XAdESResult, error) {
	o := opts.clone()
	d, err := xmldsig.Parse(data, o.Limits)
	if err != nil {
		return nil, err
	}
	return verifyDocument(d, &o)
}

func verifyDocument(d *xmldsig.Document, o *VerifyOptions) (*XAdESResult, error) {
	given, err := callerEvidence(o)
	if err != nil {
		return nil, err
	}
	res := &XAdESResult{Document: d}
	list := d.Signatures()
	if len(list) == 0 {
		return res, ErrNoSignatures
	}
	max := o.Limits.MaxSignatures
	if max <= 0 {
		max = 64
	}
	if len(list) > max {
		return res, limited("signature count")
	}
	var first error
	// The signatures of a document share one budget of digested octets.
	budget := xmldsig.NewBudget(o.Limits)
	for i, s := range list {
		c := examine(d, s, o, given, budget)
		if budget.Exhausted() {
			return &XAdESResult{Document: d}, limited("digested octets")
		}
		if c.out.Indication != TotalPassed {
			e := &VerifyError{i, c.out.Indication, c.out.SubIndication, c.err}
			c.out.Error = e
			if first == nil {
				first = e
			}
		}
		res.Signatures = append(res.Signatures, c.out)
	}
	return res, first
}

// examination is the state of the verification of one signature, which
// augmentation goes on to use.
type examination struct {
	doc    *xmldsig.Document
	sig    xmldsig.Element
	opts   *VerifyOptions
	props  properties
	ev     *evidence
	val    validator
	signer *certificate
	out    *XAdESSignature
	err    error // the detail behind out.SubIndication
	// valueFailed is set when the signature value did not verify.
	valueFailed bool
	budget      *xmldsig.Budget

	stamps []*stamp
}

// stamp is one time-stamp container of the unsigned properties.
type stamp struct {
	kind     TimestampKind
	element  xmldsig.Element
	position int // among the unsigned properties
	token    *token
	der      []byte
	result   *Timestamp
}

// fail records the first reason against the signature. A failure outweighs
// anything indeterminate recorded before it.
func (c *examination) fail(i Indication, sub SubIndication, err error) {
	if c.out.SubIndication == "" || i == TotalFailed && c.out.Indication != TotalFailed {
		c.out.Indication, c.out.SubIndication, c.err = i, sub, err
	}
}

// examine verifies one signature. given is the evidence of the caller, and
// budget what is left for the document.
func examine(d *xmldsig.Document, sig xmldsig.Element, o *VerifyOptions, given *evidence, budget *xmldsig.Budget) *examination {
	c := &examination{doc: d, sig: sig, opts: o, ev: given.clone(), budget: budget, out: &XAdESSignature{Element: sig, BestSignatureTime: o.Time, validationTime: o.Time}}
	c.out.ID, _ = sig.Attr("", "Id")
	c.val = newValidator(o, c.ev)
	c.run()
	if c.out.SubIndication == "" {
		c.out.Indication = TotalPassed
	}
	c.qualify()
	return c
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

func (c *examination) run() {
	var err error
	if c.props, err = readProperties(c.sig); err != nil {
		c.fail(TotalFailed, FormatFailure, err)
		return
	}
	if err := c.collect(); err != nil {
		c.fail(Indeterminate, SigConstraintsFailure, err)
		return
	}
	refs, err := c.props.signingCertificates()
	if err != nil {
		c.fail(TotalFailed, FormatFailure, err)
		return
	}
	// The signer is the certificate the first reference names.
	if len(refs) > 0 && refs[0].hash != 0 && refs[0].hash.Available() {
		if err := c.opts.Policy.Check(policy.HashAlgorithm(refs[0].hash), policy.Verify, c.opts.Time).Err(); err != nil {
			c.fail(Indeterminate, CryptoConstraintsFailure, err)
		}
		for _, x := range c.ev.certs {
			h := refs[0].hash.New()
			h.Write(x.raw)
			if x.key != nil && subtle.ConstantTimeCompare(h.Sum(nil), refs[0].digest) == 1 {
				c.signer = x
				break
			}
		}
	}
	c.integrity()
	// Only when nothing is signed that names a certificate, and only when asked
	// for, is the one in KeyInfo taken.
	unreferenced := len(refs) == 0 && c.opts.AllowUnreferencedCertificate &&
		c.out.Integrity == Passed && c.out.Signature.PKIXCertificate != nil
	if unreferenced {
		x, err := c.ev.addCertificate(c.out.Signature.PKIXCertificate.Raw, true)
		if err != nil {
			c.ev.note(err)
		}
		c.signer = x
	}
	if c.signer == nil {
		c.out.SigningCertificate = Failed
		switch {
		case len(refs) > 0 && refs[0].hash == 0:
			c.fail(Indeterminate, CryptoConstraintsFailure, unsupported("digest algorithm of the signing certificate reference"))
		case len(refs) > 0 && c.out.Integrity == Passed:
			// A key that the signed reference does not name made the
			// signature.
			c.fail(TotalFailed, SigConstraintsFailure, tampered("the signing certificate is not the one the signature names"))
		default:
			c.fail(Indeterminate, NoSigningCertificateFound, errs.New(errs.ErrWrongKey, "ades: no signed reference to a certificate at hand"))
		}
	} else {
		if !c.valueFailed && !unreferenced {
			c.out.SigningCertificate = Passed
		}
		c.out.Certificate, c.out.PKIXCertificate = c.signer.x, c.signer.full
	}
	signed := c.out.Integrity == Passed && c.signed()
	if signed {
		c.props.report(c.out)
		c.constraints()
	}
	c.timestamps()
	c.certificate()
	c.level(signed, len(refs) > 0)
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

// collect gathers the certificates and revocation data of KeyInfo and of the
// unsigned properties, and the time-stamps. What cannot be taken in is noted:
// see evidence.unread.
func (c *examination) collect() error {
	// take reads one base64 value and hands it to add.
	take := func(x xmldsig.Element, add func([]byte) error) {
		der, err := binaryValue(x)
		if err == nil {
			err = add(der)
		}
		if err != nil {
			c.ev.note(err)
		}
	}
	certificate := func(der []byte) error {
		_, err := c.ev.addCertificate(der, true)
		return err
	}
	crl := func(der []byte) error { return c.ev.addCRL(der, true) }
	ocsp := func(der []byte) error { return c.ev.addOCSP(der, true) }
	// each takes every child of e of the one name, and notes any other.
	each := func(e xmldsig.Element, local string, add func([]byte) error) {
		for _, x := range e.Children() {
			if isXA(x, local) {
				take(x, add)
			} else {
				c.ev.note(unsupported("validation data of a kind that is not read"))
			}
		}
	}
	certificates := func(e xmldsig.Element) { each(e, "EncapsulatedX509Certificate", certificate) }
	revocations := func(e xmldsig.Element) {
		for _, x := range e.Children() {
			switch {
			case isXA(x, "CRLValues"):
				each(x, "EncapsulatedCRLValue", crl)
			case isXA(x, "OCSPValues"):
				each(x, "EncapsulatedOCSPValue", ocsp)
			default:
				c.ev.note(unsupported("revocation values of a kind that is not read"))
			}
		}
	}
	for _, key := range childrenNamed(c.sig, xmldsig.Namespace, "KeyInfo") {
		for _, data := range childrenNamed(key, xmldsig.Namespace, "X509Data") {
			for _, x := range childrenNamed(data, xmldsig.Namespace, "X509Certificate") {
				take(x, certificate)
			}
			for _, x := range childrenNamed(data, xmldsig.Namespace, "X509CRL") {
				take(x, crl)
			}
		}
	}
	unsigned := c.props.unsigned.Children()
	if len(unsigned) > maxProperties || len(c.sig.Children()) > maxProperties {
		return limited("unsigned property or object count")
	}
	for i, p := range unsigned {
		kind := TimestampKind(0)
		switch {
		case isXA(p, "CertificateValues"):
			certificates(p)
		case isXA(p, "RevocationValues"):
			revocations(p)
		case isName(p, nsXAdES141, "TimeStampValidationData"):
			for _, x := range childrenNamed(p, nsXAdES, "CertificateValues") {
				certificates(x)
			}
			for _, x := range childrenNamed(p, nsXAdES, "RevocationValues") {
				revocations(x)
			}
		case isXA(p, "SignatureTimeStamp"):
			kind = SignatureTimestamp
		case isName(p, nsXAdES141, "ArchiveTimeStamp"), isXA(p, "ArchiveTimeStamp"):
			kind = ArchiveTimestamp
		}
		if kind == 0 {
			continue
		}
		limit := c.opts.MaxTimestamps
		if limit <= 0 {
			limit = maxTimestamps
		}
		if len(c.stamps) >= limit {
			return limited("time-stamp count")
		}
		c.stamps = append(c.stamps, &stamp{kind: kind, element: p, position: i, result: &Timestamp{Kind: kind}})
	}
	return nil
}

// integrity checks the XML signature, with the key of the signing certificate
// when it is known.
func (c *examination) integrity() {
	o := &xmldsig.VerifyOptions{
		Policy: c.opts.Policy, Time: c.opts.Time, Resolver: c.opts.Resolver, Transforms: c.opts.Transforms,
		AllowBrokenManifests: c.opts.AllowBrokenManifests, Budget: c.budget,
	}
	if c.signer != nil {
		o.Keys = []crypto.PublicKey{c.signer.key}
	} else {
		o.SignatureOnly = true
	}
	res, err := c.doc.VerifySignature(c.sig, o)
	if res == nil || len(res.Signatures) != 1 {
		c.out.Integrity = Failed
		c.fail(TotalFailed, FormatFailure, err)
		return
	}
	s := res.Signatures[0]
	c.out.Signature = s
	if s.Valid {
		c.out.Integrity = Passed
		return
	}
	c.out.Integrity = Failed
	var e *xmldsig.Error
	if !errors.As(s.Error, &e) {
		c.fail(TotalFailed, FormatFailure, s.Error)
		return
	}
	if e.Rule != "manifest" {
		var r *xmldsig.Reference
		if e.Reference >= 0 && e.Reference < len(s.References) {
			r = s.References[e.Reference]
		}
		c.failed(e.Rule, r, s.Error)
		return
	}
	// Each entry that failed counts, so that one that could not be read does
	// not hide one that does not match.
	for _, m := range s.Manifests {
		for _, r := range m.References {
			var entry *xmldsig.Error
			if errors.As(r.Error, &entry) {
				c.failed(entry.Rule, r, r.Error)
			}
		}
	}
}

// failed records what the failure of a rule of xmldsig means. r is the
// reference concerned, nil when the failure is of the signature itself.
func (c *examination) failed(rule string, r *xmldsig.Reference, err error) {
	external := r != nil && r.URI != "" && r.URI[0] != '#'
	switch {
	case rule == "policy" || rule == "signature-algorithm" || rule == "digest-algorithm":
		c.fail(Indeterminate, CryptoConstraintsFailure, err)
	case rule == "signer-key":
		c.out.Integrity = NotChecked
		c.fail(Indeterminate, NoSigningCertificateFound, err)
	case rule == "dereference" && external && !errors.Is(err, errs.ErrTampered) && !errors.Is(err, errs.ErrLimit):
		c.fail(Indeterminate, SignedDataNotFound, err)
	case rule == "digest":
		c.fail(TotalFailed, HashFailure, err)
	case rule == "signature-value":
		c.fail(TotalFailed, SigCryptoFailure, err)
		// Nothing shows which key, if any, made the value.
		c.valueFailed = true
	default:
		c.fail(TotalFailed, FormatFailure, err)
	}
}

// signed reports whether the SignedProperties of this signature, and no
// others, are what its reference of that type signs, and whether the signature
// signs anything besides them (EN 319 132-1 section 4.4.2).
func (c *examination) signed() bool {
	if c.props.signed.IsZero() {
		return false
	}
	properties, data := 0, 0
	for _, r := range c.out.Signature.References {
		if r.Type != TypeSignedProperties {
			data++
			continue
		}
		properties++
		if !r.Valid || !r.Element.Same(c.props.signed) {
			properties++
		}
	}
	if properties != 1 || data == 0 || !c.out.Signature.Covers(c.props.signed) {
		c.fail(TotalFailed, FormatFailure, formatError("the signed properties of this signature are not what it signs"))
		return false
	}
	return true
}

// stampMethod is the canonicalization a time-stamp container names (EN 319
// 132-1 section 4.5).
func stampMethod(e xmldsig.Element) string {
	if m, ok := e.Child(xmldsig.Namespace, "CanonicalizationMethod"); ok {
		uri, _ := m.Attr("", "Algorithm")
		return uri
	}
	return xmldsig.C14N10
}

// imprintInput returns the octets a time-stamp of the kind is computed over.
// For an archive time-stamp, position bounds the unsigned properties included.
func (c *examination) imprintInput(kind TimestampKind, method string, position int) ([]byte, error) {
	// Nothing is canonicalized once the budget is spent.
	if err := c.budget.Charge(0); err != nil {
		return nil, err
	}
	var out []byte
	add := func(b []byte, err error) error {
		if err != nil {
			return err
		}
		if err := c.budget.Charge(int64(len(b))); err != nil {
			return err
		}
		out = append(out, b...)
		return nil
	}
	element := func(e xmldsig.Element) error { return add(e.Canonicalize(method)) }
	value, ok := c.sig.Child(xmldsig.Namespace, "SignatureValue")
	if !ok {
		return nil, formatError("no SignatureValue")
	}
	// EN 319 132-1 section 5.3.
	if kind == SignatureTimestamp {
		err := element(value)
		return out, err
	}
	// Section 5.5.2.2: the data of the references, SignedInfo, SignatureValue,
	// KeyInfo, the unsigned properties before this one, and the other Objects.
	if c.out.Integrity != Passed {
		return nil, tampered("the signature does not verify")
	}
	for _, r := range c.out.Signature.References {
		if err := add(r.Octets(method)); err != nil {
			return nil, err
		}
	}
	info, _ := c.sig.Child(xmldsig.Namespace, "SignedInfo")
	parts := []xmldsig.Element{info, value}
	if key, ok := c.sig.Child(xmldsig.Namespace, "KeyInfo"); ok {
		parts = append(parts, key)
	}
	for i, p := range c.props.unsigned.Children() {
		if i < position {
			parts = append(parts, p)
		}
	}
	for _, o := range childrenNamed(c.sig, xmldsig.Namespace, "Object") {
		if len(childrenNamed(o, nsXAdES, "QualifyingProperties")) == 0 {
			parts = append(parts, o)
		}
	}
	for _, p := range parts {
		if err := element(p); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// readStamp checks one container: a token in it over the right data, signed by
// an authority trusted at proof, the earliest later time that is itself
// proven.
func (c *examination) readStamp(s *stamp, proof time.Time) error {
	if len(childrenNamed(s.element, nsXAdES, "Include")) > 0 {
		return unsupported("the distributed form of time-stamp is not supported")
	}
	tokens := childrenNamed(s.element, nsXAdES, "EncapsulatedTimeStamp")
	if len(tokens) == 0 {
		return unsupported("no encapsulated time-stamp")
	}
	if len(tokens) > 4 {
		return limited("time-stamp token count")
	}
	// The tokens are over the same octets, put together once.
	input := sync.OnceValues(func() ([]byte, error) {
		return c.imprintInput(s.kind, stampMethod(s.element), s.position)
	})
	// Several tokens are alternatives over the same data: one is enough.
	var first error
	for _, t := range tokens {
		err := func() error {
			der, err := binaryValue(t)
			if err != nil {
				return err
			}
			token, err := c.val.token(der, input, proof)
			if token != nil {
				s.result.Time, s.result.Certificate = token.time, token.signer.x
			}
			if err != nil {
				return err
			}
			if token.time.After(proof.Add(c.opts.skew())) {
				return refused("the time-stamp is later than a time that covers it")
			}
			if err := c.trusted(token, proof); err != nil {
				return err
			}
			s.token, s.der = token, der
			return nil
		}()
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	return first
}

// trusted judges the authority of a token at the proven time.
func (c *examination) trusted(t *token, proof time.Time) error {
	p := c.val.path(t.signer, pathQuery{at: proof, purpose: forTimestamping})
	switch {
	case p.status != ChainTrusted:
		return p.err
	case p.revocation == RevocationRevoked:
		return p.err
	case p.revocation != RevocationGood && !c.opts.AllowUnknownRevocation:
		return p.err
	}
	return nil
}

// timestamps checks the time-stamps, the archive ones first and the latest of
// them first, so that each archive time-stamp that holds dates what it covers,
// and nothing else.
func (c *examination) timestamps() {
	process := c.opts.Process
	if process != ProcessBasic {
		for _, t := range c.opts.Proofs {
			if t.Before(c.out.BestSignatureTime) {
				c.out.BestSignatureTime, c.out.providedProof = t, true
			}
		}
	}
	for _, kind := range []TimestampKind{ArchiveTimestamp, SignatureTimestamp} {
		if process == ProcessBasic || process == ProcessWithTime && kind == ArchiveTimestamp {
			continue
		}
		for _, s := range slices.Backward(c.stamps) {
			if s.kind != kind {
				continue
			}
			if err := c.readStamp(s, c.proofFor(s)); err != nil {
				s.result.Status, s.result.Error = Failed, err
				continue
			}
			s.result.Status = Passed
			if s.token.time.Before(c.out.BestSignatureTime) {
				c.out.BestSignatureTime, c.out.providedProof = s.token.time, false
			}
		}
	}
	for _, s := range c.stamps {
		c.out.Timestamps = append(c.out.Timestamps, s.result)
	}
}

// proofFor returns the earliest time s is proven to have existed at: that of
// the passed archive time-stamps after it, which are over it (EN 319 102-1
// section 5.6.2.3), and otherwise the time of verification.
func (c *examination) proofFor(s *stamp) time.Time {
	proof := c.opts.Time
	for _, a := range c.passed(ArchiveTimestamp) {
		if a.position > s.position && a.token.time.Before(proof) {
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
	if p.revocation == RevocationRevoked || p.revocation != RevocationGood && !c.opts.AllowUnknownRevocation {
		c.fail(Indeterminate, p.sub, p.err)
	}
}

func (c *examination) passed(kind TimestampKind) []*stamp {
	var out []*stamp
	for _, s := range c.stamps {
		if s.kind == kind && s.result.Status == Passed {
			out = append(out, s)
		}
	}
	return out
}

func (c *examination) level(signed, named bool) {
	if !signed || !named || c.out.SigningTime.IsZero() {
		return
	}
	c.out.Level = LevelB
	if len(c.passed(SignatureTimestamp)) == 0 {
		return
	}
	c.out.Level = LevelT
	if !c.carriesValidationData() {
		return
	}
	c.out.Level = LevelLT
	if len(c.passed(ArchiveTimestamp)) > 0 {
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
