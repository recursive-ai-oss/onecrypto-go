package cms

import (
	"bytes"
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// VerifyOptions controls verification. A nil *VerifyOptions is the zero value,
// which fails with ErrNoTrustAnchors: say what to trust, or set SignatureOnly.
type VerifyOptions struct {
	// Roots are the trust anchors.
	Roots []*x509.Certificate
	// Intermediates are untrusted certificates that may complete a chain, in
	// addition to those carried in the message.
	Intermediates []*x509.Certificate
	// SignatureOnly checks the signatures and decides no trust. Success then
	// says nothing about who signed: anyone can make a certificate with any
	// name.
	SignatureOnly bool
	// Certificates are candidates for signer certificates the message does
	// not carry.
	Certificates []*x509.Certificate
	// Time is the instant at which certificates and algorithms are judged.
	// Zero means now. The signing-time attribute is never used for this.
	Time time.Time
	// KeyUsages lists the extended key usages of which a signer's chain must
	// allow one. Empty means any; S/MIME callers should set
	// x509.ExtKeyUsageEmailProtection.
	KeyUsages []x509.ExtKeyUsage
	// Policy judges algorithms and keys and sets the limits. Nil means
	// policy.Standard, which refuses MD5 signatures: see
	// [policy.Policy.AllowExistingMD5].
	Policy *policy.Policy
}

// ChainStatus says whether a signer's certificate is trusted.
type ChainStatus uint8

// The chain statuses.
const (
	// ChainNotChecked means trust was not asked about.
	ChainNotChecked ChainStatus = iota
	// ChainUntrusted means no acceptable path to a root was found.
	ChainUntrusted
	// ChainUnknown means the question could not be decided.
	ChainUnknown
	// ChainTrusted means the certificate chains to one of the roots. It does
	// not say the certificate is unrevoked: see RevocationStatus.
	ChainTrusted
)

// String returns a short lower-case name.
func (s ChainStatus) String() string {
	switch s {
	case ChainUntrusted:
		return "untrusted"
	case ChainUnknown:
		return "unknown"
	case ChainTrusted:
		return "trusted"
	}
	return "not checked"
}

// RevocationStatus says what is known about revocation.
type RevocationStatus uint8

// The revocation statuses. Revocation is not yet checked, so results carry
// RevocationUnknown.
const (
	RevocationUnknown RevocationStatus = iota
	RevocationGood
	RevocationRevoked
)

// String returns a short lower-case name.
func (s RevocationStatus) String() string {
	switch s {
	case RevocationGood:
		return "good"
	case RevocationRevoked:
		return "revoked"
	}
	return "unknown"
}

// SignerResult is what was found out about one signer. The signature and the
// trust in the certificate are separate answers.
type SignerResult struct {
	// Signer is the parsed SignerInfo, with its attributes.
	Signer *SignerInfo
	// Certificate is the signer certificate. It is nil when none was found or
	// crypto/x509 cannot represent it.
	Certificate *x509.Certificate
	// PKIXCertificate is the same certificate as received, nil when none was
	// found.
	PKIXCertificate *pkix.Certificate

	// SignatureValid is true when the signature and everything it covers
	// check out under the certificate's key and the policy.
	SignatureValid bool
	// SignatureError is a *SignerError saying why SignatureValid is false.
	SignatureError error

	// DigestAlgorithm and KeyAlgorithm are empty when not recognised.
	DigestAlgorithm policy.Algorithm
	KeyAlgorithm    policy.Algorithm
	// RSAPSS is true for an RSASSA-PSS signature.
	RSAPSS bool
	// SigningTime is the signer's own claim, zero when absent. It is covered
	// by the signature only when SignatureValid is true.
	SigningTime time.Time
	// Warnings lists weak or deprecated algorithms that were accepted.
	Warnings []policy.Decision

	Chain ChainStatus
	// ChainError says why Chain is not ChainTrusted.
	ChainError error
	// Chains are the verified paths, leaf first.
	Chains     [][]*x509.Certificate
	Revocation RevocationStatus

	// Countersignatures has one entry for each countersignature over this
	// signature (RFC 5652 11.4), judged like a signer. They never change the
	// answer about this signer or the error of the verification: anyone who
	// holds a message can add or remove one. Check each one's SignatureValid,
	// or Trusted, before relying on it. Signer is nil in an entry whose
	// countersignature could not be read. A countersignature over a signature
	// that did not verify, whatever the reason, is never Trusted: its
	// SignatureValid then says only that the key signed those octets. Signers
	// can be removed from a message without any error: a caller that needs
	// particular signers must look for them.
	Countersignatures []*SignerResult

	// unbacked marks a countersignature over a signature that is not verified.
	unbacked bool
}

// Trusted reports whether the signature is valid and the certificate chains to
// one of the given roots.
func (r *SignerResult) Trusted() bool {
	return r != nil && r.SignatureValid && !r.unbacked && r.Chain == ChainTrusted
}

// Result is the outcome of verifying a SignedData.
type Result struct {
	// ContentType is the type of the signed content.
	ContentType asn1.ObjectIdentifier
	Detached    bool
	// Signers has one entry per SignerInfo, in message order.
	Signers []*SignerResult
	// Certificates and CRLs are those carried in the message. Nothing vouches
	// for them.
	Certificates []*pkix.Certificate
	CRLs         [][]byte
}

// SignerError is the reason a signer was not accepted.
type SignerError struct {
	// Signer is the index of the SignerInfo.
	Signer int
	// Countersignature is true when the error is about a countersignature
	// over that signer, not about the signer itself.
	Countersignature bool
	// Rule names the check that failed, for example "message-digest".
	Rule string
	// Reference is the clause the rule comes from.
	Reference string
	// Err carries the detail and matches one of the onecrypto error
	// categories.
	Err error
}

func (e *SignerError) Error() string {
	who := "cms: signer " + strconv.Itoa(e.Signer)
	if e.Countersignature {
		who += " countersignature"
	}
	return who + ": " + e.Rule + " (" + e.Reference + "): " + e.Err.Error()
}

// Unwrap returns the detail.
func (e *SignerError) Unwrap() error { return e.Err }

type ruleError struct {
	rule, reference string
	err             error
}

func fail(rule, reference string, category error, format string, args ...any) *ruleError {
	return &ruleError{rule, reference, errs.New(category, fmt.Sprintf(format, args...))}
}

// digests supplies content digests: computed on demand from content held in
// memory, or computed beforehand while the content streamed past.
type digests struct {
	content []byte
	held    bool // content holds all of it
	sums    map[crypto.Hash][]byte
	// attrs has seen all of the content, when it was read as a stream.
	attrs *attrSetDetector
}

// isAttributeSet reports whether the content could be the signed attributes of
// another message. Content that was not looked at counts as if it were.
func (d *digests) isAttributeSet() bool {
	if d.attrs == nil {
		if !d.held {
			return true
		}
		d.attrs = &attrSetDetector{}
		d.attrs.Write(d.content)
	}
	return d.attrs.found()
}

func (d *digests) sum(h crypto.Hash) ([]byte, bool) {
	if s, ok := d.sums[h]; ok {
		return s, true
	}
	if !d.held {
		return nil, false
	}
	w := newHash(h)
	w.Write(d.content)
	if d.sums == nil {
		d.sums = map[crypto.Hash][]byte{}
	}
	d.sums[h] = w.Sum(nil)
	return d.sums[h], true
}

type verifier struct {
	opts          VerifyOptions
	policy        *policy.Policy
	limits        policy.Limits
	at            time.Time
	sd            *SignedData
	certs         []*pkix.Certificate
	roots         *x509.CertPool
	intermediates *x509.CertPool
	// chains caches path building, which signers of one certificate share.
	chains map[string]chainResult
	// direct is how many more content octets may be verified directly.
	direct int64
	// countersignatures is how many more may be checked in this message.
	countersignatures int
}

type chainResult struct {
	chains [][]*x509.Certificate
	err    error
}

func newVerifier(opts *VerifyOptions) *verifier {
	v := &verifier{}
	if opts != nil {
		v.opts = *opts
	}
	v.policy = v.opts.Policy
	if v.policy == nil {
		v.policy = policy.Standard()
	}
	v.limits = v.policy.Limits.WithDefaults()
	v.direct = v.limits.MaxContentSize
	v.countersignatures = v.limits.MaxSigners
	v.chains = map[string]chainResult{}
	v.at = v.opts.Time
	if v.at.IsZero() {
		v.at = time.Now()
	}
	return v
}

// maxCandidates bounds the certificates tried for one signer identifier.
const maxCandidates = 8

func (v *verifier) run(sd *SignedData, d *digests) (*Result, error) {
	v.sd = sd
	res := &Result{
		ContentType:  sd.ContentType,
		Detached:     sd.Detached,
		Certificates: slices.Clone(sd.Certificates),
		CRLs:         slices.Clone(sd.CRLs),
	}
	if len(sd.Signers) == 0 {
		return res, ErrNoSigners
	}
	v.certs = slices.Clone(sd.Certificates)
	for _, c := range v.opts.Certificates {
		if p, err := pkix.FromX509(c); err == nil {
			v.certs = append(v.certs, p)
		}
	}
	trust := !v.opts.SignatureOnly && len(v.opts.Roots) > 0
	if trust {
		v.roots, v.intermediates = x509.NewCertPool(), x509.NewCertPool()
		for _, c := range v.opts.Roots {
			v.roots.AddCert(c)
		}
		for _, c := range v.opts.Intermediates {
			v.intermediates.AddCert(c)
		}
		for _, c := range sd.Certificates {
			if x, err := c.X509(); err == nil {
				v.intermediates.AddCert(x)
			}
		}
	}
	for i, si := range sd.Signers {
		r := v.signer(subject{index: i, contentType: sd.ContentType, d: d}, si, trust)
		res.Signers = append(res.Signers, r)
		if err := v.checkCountersignatures(i, r, trust); err != nil {
			return nil, err
		}
	}

	for _, r := range res.Signers {
		if !r.SignatureValid {
			return res, r.SignatureError
		}
	}
	if v.opts.SignatureOnly {
		return res, nil
	}
	if !trust {
		return res, ErrNoTrustAnchors
	}
	for i, r := range res.Signers {
		if r.Chain != ChainTrusted {
			return res, &SignerError{i, false, "chain", "RFC 5280 6", errs.Wrap(errs.ErrPolicy, "certificate is "+r.Chain.String(), r.ChainError)}
		}
	}
	return res, nil
}

// candidates returns the certificates the signer identifier names.
func (v *verifier) candidates(si *SignerInfo) []*pkix.Certificate {
	var out []*pkix.Certificate
	for _, c := range v.certs {
		var match bool
		if si.Issuer != nil {
			match = si.SerialNumber != nil && bytes.Equal(c.Issuer.Raw, si.Issuer.Raw) && c.SerialNumber.Cmp(si.SerialNumber) == 0
		} else {
			id, ok := c.SubjectKeyID()
			match = ok && bytes.Equal(id, si.SubjectKeyID)
		}
		if match && !slices.ContainsFunc(out, func(o *pkix.Certificate) bool { return bytes.Equal(o.Raw, c.Raw) }) {
			out = append(out, c)
			if len(out) == maxCandidates {
				break
			}
		}
	}
	return out
}

// subject is what one SignerInfo signs.
type subject struct {
	// index is that of the signer of the SignedData concerned.
	index int
	// contentType is the content type of the message, and nil for a
	// countersignature, which signs a signature value and has none.
	contentType asn1.ObjectIdentifier
	d           *digests
}

func (v *verifier) signer(what subject, si *SignerInfo, trust bool) *SignerResult {
	d := what.d
	r := &SignerResult{Signer: si}
	if t, ok := si.SigningTime(); ok {
		r.SigningTime = t
	}
	candidates := v.candidates(si)
	if len(candidates) > 0 {
		r.setCertificate(candidates[0])
	}
	reject := func(e *ruleError) *SignerResult {
		r.SignatureError = &SignerError{what.index, what.contentType == nil, e.rule, e.reference, e.err}
		return r
	}

	hash, ok := signerDigestHash(si.DigestAlgorithm)
	if !ok {
		return reject(fail("digest-algorithm", "RFC 5652 5.3", errs.ErrUnsupported, "digest algorithm %v not supported", si.DigestAlgorithm.Algorithm))
	}
	r.DigestAlgorithm = hashAlgorithm(hash)
	s, e := signatureScheme(si.SignatureAlgorithm, hash)
	if e != nil {
		return reject(e)
	}
	r.RSAPSS = s.kind == kindPSS
	hashes := []crypto.Hash{hash}
	if s.kind == kindPSS && s.mgf != hash {
		hashes = append(hashes, s.mgf)
	}
	for _, h := range hashes {
		decision := v.policy.Check(hashAlgorithm(h), policy.Verify, v.at)
		if err := decision.Err(); err != nil {
			return reject(&ruleError{"policy", "policy", err})
		}
		if decision.Verdict == policy.Flagged {
			r.Warnings = append(r.Warnings, decision)
		}
	}

	// signed is what the signature covers: the signed attributes, or the
	// content itself.
	signed := si.SignedAttributesDER()
	switch {
	case signed != nil:
		if e := v.checkAttributes(what, si, hash); e != nil {
			return reject(e)
		}
	// RFC 5652 5.3: signed attributes are required for any content type
	// other than id-data. A countersignature has no content type.
	case what.contentType != nil && !what.contentType.Equal(OIDData):
		return reject(fail("attributes", "RFC 5652 5.3", errs.ErrFormat, "signed attributes are required for this content type"))
	case d.isAttributeSet():
		return reject(fail("stripped-attributes", "RFC 5652 5.4", errs.ErrTampered,
			"the content is a set of signed attributes: this can be another message's signature"))
	}

	if len(candidates) == 0 {
		return reject(fail("signer-certificate", "RFC 5652 5.3", errs.ErrWrongKey, "no certificate matches the signer identifier"))
	}
	var first *ruleError
	warnings := slices.Clip(r.Warnings)
	for _, c := range candidates {
		decision, e := v.checkSignature(si, c, s, signed, d)
		if e != nil {
			if first == nil {
				first = e
			}
			continue
		}
		r.setCertificate(c)
		r.KeyAlgorithm = decision.Algorithm
		r.Warnings = warnings
		if decision.Verdict == policy.Flagged {
			r.Warnings = append(warnings, decision)
		}
		r.SignatureValid = true
		if trust {
			v.checkChain(r)
		}
		// Another certificate with the same identifier may be the trusted one.
		if !trust || r.Chain == ChainTrusted {
			break
		}
	}
	if !r.SignatureValid {
		return reject(first)
	}
	return r
}

func (r *SignerResult) setCertificate(c *pkix.Certificate) {
	r.PKIXCertificate = c
	r.Certificate, _ = c.X509()
}

// checkAttributes applies RFC 5652 5.3 and 11 to the signed attributes.
func (v *verifier) checkAttributes(what subject, si *SignerInfo, hash crypto.Hash) *ruleError {
	d := what.d
	seen := make(map[string]bool, len(si.SignedAttributes))
	for _, a := range si.SignedAttributes {
		t := a.Type.String()
		if seen[t] {
			return fail("attributes", "RFC 5652 11", errs.ErrFormat, "attribute %s appears twice", t)
		}
		seen[t] = true
	}
	// one returns the single value of a signed attribute.
	one := func(t asn1.ObjectIdentifier, rule, ref string) (der.Element, *ruleError) {
		values, ok := si.SignedAttribute(t)
		if !ok {
			return der.Element{}, fail(rule, ref, errs.ErrFormat, "the attribute is missing")
		}
		if len(values) != 1 {
			return der.Element{}, fail(rule, ref, errs.ErrFormat, "the attribute does not have exactly one value")
		}
		e, err := der.Options{}.Decode(values[0])
		if err != nil {
			return der.Element{}, fail(rule, ref, errs.ErrFormat, "malformed value")
		}
		return e, nil
	}

	if what.contentType == nil {
		// RFC 5652 11.4: a countersignature has no content type.
		if _, ok := si.SignedAttribute(OIDAttributeContentType); ok {
			return fail("content-type", "RFC 5652 11.4", errs.ErrFormat, "a countersignature must not have this attribute")
		}
	} else {
		ct, e := one(OIDAttributeContentType, "content-type", "RFC 5652 11.1")
		if e != nil {
			return e
		}
		if t, err := ct.OID(); err != nil || !ct.IsUniversal(der.TagOID) {
			return fail("content-type", "RFC 5652 11.1", errs.ErrFormat, "malformed value")
		} else if !t.Equal(what.contentType) {
			return fail("content-type", "RFC 5652 11.1", errs.ErrTampered, "does not match the content type of the message")
		}
	}

	md, e := one(OIDAttributeMessageDigest, "message-digest", "RFC 5652 11.2")
	if e != nil {
		return e
	}
	if !md.IsUniversal(der.TagOctetString) || md.Constructed {
		return fail("message-digest", "RFC 5652 11.2", errs.ErrFormat, "malformed value")
	}
	sum, ok := d.sum(hash)
	if !ok {
		return fail("message-digest", "RFC 5652 5.1", errs.ErrFormat, "the digest algorithm is not listed ahead of the content")
	}
	if subtle.ConstantTimeCompare(md.Content, sum) != 1 {
		return fail("message-digest", "RFC 5652 11.2", errs.ErrTampered, "the content does not match the signed digest")
	}

	if _, ok := si.SignedAttribute(OIDAttributeSigningTime); ok {
		st, e := one(OIDAttributeSigningTime, "signing-time", "RFC 5652 11.3")
		if e != nil {
			return e
		}
		if _, err := st.Time(); err != nil {
			return fail("signing-time", "RFC 5652 11.3", errs.ErrFormat, "malformed value")
		}
	}

	if _, ok := si.SignedAttribute(OIDAttributeAlgorithmProtection); ok {
		p, e := one(OIDAttributeAlgorithmProtection, "algorithm-protection", "RFC 6211")
		if e != nil {
			return e
		}
		return checkAlgorithmProtection(p, si)
	}
	return nil
}

func checkAlgorithmProtection(p der.Element, si *SignerInfo) *ruleError {
	const rule, ref = "algorithm-protection", "RFC 6211"
	bad := fail(rule, ref, errs.ErrFormat, "malformed value")
	f, err := p.ChildrenMax(2)
	// SignerInfo uses the signatureAlgorithm [1] form only.
	if err != nil || !p.IsUniversal(der.TagSequence) || len(f) != 2 || !f[1].IsContext(1) {
		return bad
	}
	digest, err := pkix.ParseAlgorithmIdentifier(f[0])
	if err != nil {
		return bad
	}
	// The [1] tag replaces the SEQUENCE tag of an AlgorithmIdentifier.
	seq := f[1]
	seq.Class, seq.Tag = der.ClassUniversal, der.TagSequence
	signature, err := pkix.ParseAlgorithmIdentifier(seq)
	if err != nil {
		return bad
	}
	same := func(a, b pkix.AlgorithmIdentifier) bool {
		return a.Algorithm.Equal(b.Algorithm) &&
			(bytes.Equal(a.Parameters, b.Parameters) || a.HasNullOrNoParameters() && b.HasNullOrNoParameters())
	}
	if !same(digest, si.DigestAlgorithm) || !same(signature, si.SignatureAlgorithm) {
		return fail(rule, ref, errs.ErrTampered, "the algorithms of the SignerInfo are not the signed ones")
	}
	return nil
}

// checkSigningCertificate requires the ESS attribute, when present, to name
// the certificate (RFC 2634 5.4, RFC 5035).
func (v *verifier) checkSigningCertificate(si *SignerInfo, c *pkix.Certificate) *ruleError {
	const rule, ref = "signing-certificate", "RFC 5035"
	bad := fail(rule, ref, errs.ErrFormat, "malformed value")
	for _, version := range []struct {
		oid  asn1.ObjectIdentifier
		hash crypto.Hash
		v2   bool
	}{{OIDAttributeSigningCertificate, crypto.SHA1, false}, {OIDAttributeSigningCertificateV2, crypto.SHA256, true}} {
		values, ok := si.SignedAttribute(version.oid)
		if !ok {
			continue
		}
		if len(values) != 1 {
			return bad
		}
		e, err := der.Options{}.Decode(values[0])
		if err != nil {
			return bad
		}
		// SigningCertificate, its certs list, and the first ESSCertID.
		for range 2 {
			f, err := e.ChildrenMax(v.limits.MaxCertificates)
			if err != nil || len(f) == 0 || !e.IsUniversal(der.TagSequence) {
				return bad
			}
			e = f[0]
		}
		id, err := e.ChildrenMax(3)
		if err != nil || len(id) == 0 || !e.IsUniversal(der.TagSequence) {
			return bad
		}
		hash := version.hash
		if version.v2 && id[0].IsUniversal(der.TagSequence) {
			a, err := pkix.ParseAlgorithmIdentifier(id[0])
			if err != nil {
				return bad
			}
			var known bool
			if hash, known = digestHash(a); !known {
				return fail(rule, ref, errs.ErrUnsupported, "certificate hash algorithm not supported")
			}
			if err := v.policy.Check(policy.HashAlgorithm(hash), policy.Verify, v.at).Err(); err != nil {
				return &ruleError{"policy", "policy", err}
			}
			id = id[1:]
		}
		if len(id) == 0 || !id[0].IsUniversal(der.TagOctetString) || id[0].Constructed {
			return bad
		}
		h := hash.New()
		h.Write(c.Raw)
		if !bytes.Equal(h.Sum(nil), id[0].Content) {
			return fail(rule, ref, errs.ErrTampered, "the signer named a different certificate")
		}
	}
	return nil
}

func (v *verifier) checkSignature(si *SignerInfo, c *pkix.Certificate, s scheme, signed []byte, d *digests) (policy.Decision, *ruleError) {
	var none policy.Decision
	const rule, ref = "signature", "RFC 5652 5.6"
	if e := v.checkSigningCertificate(si, c); e != nil {
		return none, e
	}
	key, err := certificateKey(c)
	if err != nil {
		return none, &ruleError{rule, ref, err}
	}
	decision := v.policy.CheckKey(key.pub, policy.Verify, v.at)
	if err := decision.Err(); err != nil {
		return none, &ruleError{"policy", "policy", err}
	}
	if !s.fits(key.pub) {
		return none, fail(rule, ref, errs.ErrWrongKey, "the certificate key does not fit the signature algorithm")
	}
	if !key.allows(s) {
		return none, fail(rule, "RFC 4055 3.3", errs.ErrWrongKey, "the certificate key does not allow this signature algorithm")
	}

	// message is the digest of what is signed, or for EdDSA the signed
	// octets themselves.
	message := signed
	switch {
	case s.kind.pure():
		if message == nil {
			if !d.held {
				return none, fail(rule, "RFC 8419 3", errs.ErrUnsupported,
					"EdDSA without signed attributes needs the whole content: use VerifyBytes or VerifyDetached")
			}
			// Each such check hashes the whole content again, so signers and
			// certificates must not multiply the work without bound.
			if v.direct -= int64(len(d.content)); v.direct < 0 {
				return none, fail(rule, "RFC 8419 3", errs.ErrLimit, "too many signatures directly over this content")
			}
			message = d.content
		}
	case signed != nil:
		h := newHash(s.hash)
		h.Write(signed)
		message = h.Sum(nil)
	default:
		sum, ok := d.sum(s.hash)
		if !ok {
			return none, fail(rule, "RFC 5652 5.1", errs.ErrFormat, "the digest algorithm is not listed ahead of the content")
		}
		message = sum
	}
	if !s.verify(key.pub, message, si.Signature) {
		return none, fail(rule, ref, errs.ErrTampered, "the signature is not valid for this key")
	}
	return decision, nil
}

// checkCountersignatures judges the countersignatures over one signer, and
// those over them, without recursion. Only a limit makes it fail.
func (v *verifier) checkCountersignatures(index int, signer *SignerResult, trust bool) error {
	type target struct {
		r     *SignerResult
		depth int
	}
	todo := []target{{signer, 1}}
	for len(todo) > 0 {
		t := todo[0]
		todo = todo[1:]
		// RFC 5652 11.4: the attribute may occur several times, each with
		// several values.
		for _, a := range t.r.Signer.UnsignedAttributes {
			if !a.Type.Equal(OIDAttributeCountersignature) {
				continue
			}
			for _, value := range a.Values {
				if v.countersignatures--; v.countersignatures < 0 {
					return limited("countersignature count")
				}
				var r *SignerResult
				si, err := v.parseCountersignature(value)
				switch {
				case err != nil:
					r = &SignerResult{SignatureError: &SignerError{index, true, "countersignature", "RFC 5652 11.4", err}}
				case t.depth > v.limits.MaxCountersignatureDepth:
					r = &SignerResult{Signer: si, SignatureError: &SignerError{index, true, "countersignature", "RFC 5652 11.4", limited("countersignature depth")}}
				default:
					d := &digests{content: t.r.Signer.Signature, held: true}
					r = v.signer(subject{index: index, d: d}, si, trust)
					// Signing the value of a signature that does not verify says
					// nothing about that signer: an old signature over any octets
					// would "countersign" a made-up signer holding them.
					if !t.r.SignatureValid || t.r.unbacked {
						r.disown()
					}
					todo = append(todo, target{r, t.depth + 1})
				}
				t.r.Countersignatures = append(t.r.Countersignatures, r)
			}
		}
	}
	return nil
}

// disown withdraws trust from a countersignature over a signature that did not
// verify.
func (r *SignerResult) disown() {
	r.unbacked = true
	if r.Chain != ChainNotChecked {
		r.Chain, r.Chains = ChainUnknown, nil
		r.ChainError = errs.New(errs.ErrTampered, "cms: the countersigned signature is not verified")
	}
}

func (v *verifier) parseCountersignature(value []byte) (*SignerInfo, error) {
	e, err := derOptions(v.limits).Decode(value)
	if err != nil {
		return nil, err
	}
	return parseSignerInfo(e, v.limits)
}

// checkChain fills in the trust part of r.
func (v *verifier) checkChain(r *SignerResult) {
	r.Chains, r.ChainError = nil, nil
	if r.Certificate == nil {
		r.Chain = ChainUnknown
		_, r.ChainError = r.PKIXCertificate.X509()
		return
	}
	// RFC 5280 4.2.1.3, RFC 8550 4.4.2: a key usage extension must allow
	// signing.
	usage, present, err := r.PKIXCertificate.KeyUsage()
	if err != nil || present && usage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		r.Chain = ChainUntrusted
		r.ChainError = errs.New(errs.ErrPolicy, "cms: the key usage of the certificate does not allow signing")
		return
	}
	usages := v.opts.KeyUsages
	if len(usages) == 0 {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	c, ok := v.chains[string(r.Certificate.Raw)]
	if !ok {
		c.chains, c.err = r.Certificate.Verify(x509.VerifyOptions{
			Roots:         v.roots,
			Intermediates: v.intermediates,
			CurrentTime:   v.at,
			KeyUsages:     usages,
		})
		v.chains[string(r.Certificate.Raw)] = c
	}
	if c.err != nil {
		r.Chain, r.ChainError = ChainUntrusted, errs.Wrap(errs.ErrPolicy, "cms: certificate not trusted", c.err)
		return
	}
	r.Chain, r.Chains = ChainTrusted, c.chains
}

// Verify checks every signer of a parsed SignedData that carries its content.
// See [Verify] for the meaning of the result and the error.
func (sd *SignedData) Verify(opts *VerifyOptions) (*Result, error) {
	if len(sd.Signers) > 0 && (sd.Detached || sd.Content == nil) {
		return nil, malformed("call: the content is not in the SignedData, use VerifyDetached")
	}
	return newVerifier(opts).run(sd, &digests{content: sd.Content, held: true})
}

// VerifyDetached checks every signer of a parsed detached SignedData over
// content. The content is read once and not held in memory, except when a
// signer used EdDSA without signed attributes, which signs the content
// itself; that case holds it, up to the MaxContentSize limit.
func (sd *SignedData) VerifyDetached(content io.Reader, opts *VerifyOptions) (*Result, error) {
	if !sd.Detached {
		return nil, malformed("call: the message carries its own content, use Verify")
	}
	v := newVerifier(opts)
	d := &digests{sums: map[crypto.Hash][]byte{}}
	hold, bare := false, false
	var hashes hashSet
	for _, si := range sd.Signers {
		h, ok := signerDigestHash(si.DigestAlgorithm)
		if !ok {
			continue // reported for that signer
		}
		hashes.add(h)
		if si.signedAttrs == nil {
			bare = true
			hold = hold || si.SignatureAlgorithm.Algorithm.Equal(oidEd25519) || si.SignatureAlgorithm.Algorithm.Equal(oidEd448)
		}
	}
	w := hashes.writer()
	if bare && !hold {
		d.attrs = &attrSetDetector{}
		w = io.MultiWriter(w, d.attrs)
	}
	var held bytes.Buffer
	if hold {
		limit := v.limits.MaxContentSize
		n, err := io.Copy(io.MultiWriter(w, &held), io.LimitReader(content, limit+1))
		if err != nil {
			return nil, err
		}
		if n > limit {
			return nil, limited("content size")
		}
		d.content, d.held = held.Bytes(), true
	} else if len(sd.Signers) > 0 {
		if _, err := io.Copy(w, content); err != nil {
			return nil, err
		}
	}
	hashes.sumInto(d.sums)
	return v.run(sd, d)
}

// VerifyDetached reads the detached signature msg and checks it over content,
// which must be the exact signed octets (for S/MIME, the canonical MIME part).
// See [Verify] for the meaning of the result and the error, and
// [SignedData.VerifyDetached] for memory use.
func VerifyDetached(msg, content io.Reader, opts *VerifyOptions) (*Result, error) {
	l := newVerifier(opts).limits
	data, err := io.ReadAll(io.LimitReader(msg, int64(l.MaxMessageOverhead)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > l.MaxMessageOverhead {
		return nil, limited("message size")
	}
	sd, err := ParseSignedData(data, l)
	if err != nil {
		return nil, err
	}
	return sd.VerifyDetached(content, opts)
}

// VerifyBytes verifies a whole message that carries its content, and returns
// the content only when the error is nil. See [Verify] for the meaning of the
// result and the error.
func VerifyBytes(msg []byte, opts *VerifyOptions) ([]byte, *Result, error) {
	sd, err := ParseSignedData(msg, newVerifier(opts).limits)
	if err != nil {
		return nil, nil, err
	}
	res, err := sd.Verify(opts)
	if err != nil {
		return nil, res, err
	}
	return bytes.Clone(sd.Content), res, nil
}
