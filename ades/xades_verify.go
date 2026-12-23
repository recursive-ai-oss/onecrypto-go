package ades

import (
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"sync"
	"time"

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
	// ContentTimestamp is over the content, taken before signing. It proves
	// that the content existed, not the signature.
	ContentTimestamp
	// DocumentTimestamp is a PDF document time-stamp, over the file as it
	// was, the signature included.
	DocumentTimestamp
)

// String returns "signature" or "archive".
func (k TimestampKind) String() string {
	switch k {
	case SignatureTimestamp:
		return "signature"
	case ArchiveTimestamp:
		return "archive"
	case ContentTimestamp:
		return "content"
	case DocumentTimestamp:
		return "document"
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
	// Err says why Status is Failed.
	Err error
	// Warnings lists weak or deprecated algorithms that the policy flags but
	// accepts in the hash index of an archive time-stamp, such as SHA-1. They
	// do not change Status.
	Warnings []policy.Decision
	// Time is the time the token states.
	Time time.Time
	// Certificate is that of the authority, when the token could be read and
	// crypto/x509 can read it. PKIXCertificate holds it whatever its key.
	Certificate     *x509.Certificate
	PKIXCertificate *pkix.Certificate
}

// XAdESSignature is what was found out about one signature.
type XAdESSignature struct {
	// Element is the Signature element and ID its Id.
	Element xmldsig.Element
	ID      string

	Outcome

	// Signature is the XML signature underneath, with its references. It is
	// nil when the signature could not be checked at all.
	Signature *xmldsig.Signature
}

// Covers reports whether the signature signs the element with all its content,
// as [xmldsig.Signature.Covers] does. It is false for every element when the
// signature is TotalFailed or its integrity did not pass. It says nothing
// about who signed.
func (s *XAdESSignature) Covers(e xmldsig.Element) bool {
	return s != nil && s.Integrity == Passed && s.Indication != TotalFailed && s.Signature.Covers(e)
}

// xadesExam is the examination of one XML signature.
type xadesExam struct {
	*examination
	doc    *xmldsig.Document
	sig    xmldsig.Element
	props  properties
	budget *xmldsig.Budget
	result *XAdESSignature
	// valueFailed is set when the signature value did not verify.
	valueFailed bool
}

// examine verifies one signature. given is the evidence of the caller, and
// budget what is left for the document.
func examine(d *xmldsig.Document, sig xmldsig.Element, o *VerifyOptions, given *evidence, budget *xmldsig.Budget) *xadesExam {
	result := &XAdESSignature{Element: sig}
	c := &xadesExam{examination: newExamination(o, given, &result.Outcome), doc: d, sig: sig, budget: budget, result: result}
	result.ID, _ = sig.Attr("", "Id")
	result.id = result.ID
	c.run()
	c.finish()
	return c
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
	given, err := callerEvidence(&o)
	if err != nil {
		return nil, err
	}
	// The signatures of a document share one budget of digested octets.
	return verifyDocument(d, &o, given, xmldsig.NewBudget(o.Limits))
}

func verifyDocument(d *xmldsig.Document, o *VerifyOptions, given *evidence, budget *xmldsig.Budget) (*XAdESResult, error) {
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
	var failure error
	for i, s := range list {
		c := examine(d, s, o, given, budget)
		if budget.Exhausted() {
			return &XAdESResult{Document: d}, limited("digested octets")
		}
		failure = first(failure, c.verdict(i))
		res.Signatures = append(res.Signatures, c.result)
	}
	return res, failure
}

func (c *xadesExam) run() {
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
		if err := c.opts.Policy.Check(policy.HashAlgorithm(refs[0].hash), policy.UseVerify, c.opts.Time).Err(); err != nil {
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
		c.out.Integrity == Passed && c.result.Signature.PKIXCertificate != nil
	if unreferenced {
		x, err := c.ev.addCertificate(c.result.Signature.PKIXCertificate.Raw, true)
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
		c.props.report(c.result)
		c.constraints()
	}
	if s := c.result.Signature; s != nil {
		c.noteWeak(s.Warnings)
		c.out.value = s.Value
	}
	c.baseline = signed && len(refs) > 0 && !c.out.SigningTime.IsZero()
	c.timestamps()
	c.reliable()
	c.certificate()
	c.level()
}

// collect gathers the certificates and revocation data of KeyInfo and of the
// unsigned properties, and the time-stamps. What cannot be taken in is noted:
// see evidence.unread.
func (c *xadesExam) collect() error {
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
		c.stamps = append(c.stamps, c.newStamp(kind, p, i))
	}
	return nil
}

// integrity checks the XML signature, with the key of the signing certificate
// when it is known.
func (c *xadesExam) integrity() {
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
	c.result.Signature = s
	if s.Valid {
		c.out.Integrity = Passed
		return
	}
	c.out.Integrity = Failed
	var e *xmldsig.Error
	if !errors.As(s.Err, &e) {
		c.fail(TotalFailed, FormatFailure, s.Err)
		return
	}
	if e.Rule != "manifest" {
		var r *xmldsig.Reference
		if e.Reference >= 0 && e.Reference < len(s.References) {
			r = s.References[e.Reference]
		}
		c.failed(e.Rule, r, s.Err)
		return
	}
	// Each entry that failed counts, so that one that could not be read does
	// not hide one that does not match.
	for _, m := range s.Manifests {
		for _, r := range m.References {
			var entry *xmldsig.Error
			if errors.As(r.Err, &entry) {
				c.failed(entry.Rule, r, r.Err)
			}
		}
	}
}

// failed records what the failure of a rule of xmldsig means. r is the
// reference concerned, nil when the failure is of the signature itself.
func (c *xadesExam) failed(rule string, r *xmldsig.Reference, err error) {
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
func (c *xadesExam) signed() bool {
	if c.props.signed.IsZero() {
		return false
	}
	properties, data := 0, 0
	for _, r := range c.result.Signature.References {
		if r.Type != TypeSignedProperties {
			data++
			continue
		}
		properties++
		if !r.Valid || !r.Element.Same(c.props.signed) {
			properties++
		}
	}
	if properties != 1 || data == 0 || !c.result.Signature.Covers(c.props.signed) {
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
func (c *xadesExam) imprintInput(kind TimestampKind, method string, position int) ([]byte, error) {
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
	for _, r := range c.result.Signature.References {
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

// newStamp describes the container e, at position among the unsigned
// properties.
func (c *xadesExam) newStamp(kind TimestampKind, e xmldsig.Element, position int) *stamp {
	s := &stamp{kind: kind, position: position, rank: position, result: &Timestamp{Kind: kind}}
	if kind == ArchiveTimestamp {
		// EN 319 132-1 section 5.5.2.2: it is over the unsigned properties
		// before it.
		s.covers = func(o *stamp) bool { return position > o.position }
	}
	s.read = func() ([]alternative, error) {
		if len(childrenNamed(e, nsXAdES, "Include")) > 0 {
			return nil, unsupported("the distributed form of time-stamp is not supported")
		}
		tokens := childrenNamed(e, nsXAdES, "EncapsulatedTimeStamp")
		if len(tokens) > 4 {
			return nil, limited("time-stamp token count")
		}
		// The tokens are over the same octets, put together once.
		input := stampedOctets(sync.OnceValues(func() ([]byte, error) {
			return c.imprintInput(kind, stampMethod(e), position)
		}))
		var out []alternative
		for _, t := range tokens {
			der, err := binaryValue(t)
			out = append(out, alternative{der, input, err})
		}
		return out, nil
	}
	return s
}
