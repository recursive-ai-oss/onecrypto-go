package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	_ "crypto/md5" // registered to check existing signatures only
	"crypto/rsa"
	_ "crypto/sha1" // registered to check existing signatures only
	_ "crypto/sha256"
	_ "crypto/sha512"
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
	// policy.Standard.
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
}

// Trusted reports whether the signature is valid and the certificate chains to
// one of the given roots.
func (r *SignerResult) Trusted() bool {
	return r != nil && r.SignatureValid && r.Chain == ChainTrusted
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
	// Rule names the check that failed, for example "message-digest".
	Rule string
	// Reference is the clause the rule comes from.
	Reference string
	// Err carries the detail and matches one of the onecrypto error
	// categories.
	Err error
}

func (e *SignerError) Error() string {
	return "cms: signer " + strconv.Itoa(e.Signer) + ": " + e.Rule + " (" + e.Reference + "): " + e.Err.Error()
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

// Digest algorithm identifiers (RFC 3370 2, RFC 5754 2).
var digestOIDs = []struct {
	hash crypto.Hash
	oid  asn1.ObjectIdentifier
}{
	{crypto.SHA256, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}},
	{crypto.SHA384, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}},
	{crypto.SHA512, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}},
	{crypto.SHA224, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}},
	{crypto.SHA1, asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}},
	{crypto.MD5, asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5}},
}

func digestHash(a pkix.AlgorithmIdentifier) (crypto.Hash, bool) {
	// RFC 5754 2: parameters are absent, and NULL must be accepted.
	if !a.HasNullOrNoParameters() {
		return 0, false
	}
	for _, d := range digestOIDs {
		if d.oid.Equal(a.Algorithm) {
			return d.hash, true
		}
	}
	return 0, false
}

var (
	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAPSS        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidEd25519       = asn1.ObjectIdentifier{1, 3, 101, 112}
)

type signatureKind uint8

const (
	kindRSA signatureKind = iota + 1
	kindPSS
	kindECDSA
	kindEd25519
)

var signatureOIDs = []struct {
	oid  asn1.ObjectIdentifier
	kind signatureKind
	hash crypto.Hash // 0: taken from the digest algorithm
}{
	{oidRSAEncryption, kindRSA, 0},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 4}, kindRSA, crypto.MD5},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}, kindRSA, crypto.SHA1},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 14}, kindRSA, crypto.SHA224},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, kindRSA, crypto.SHA256},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}, kindRSA, crypto.SHA384},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}, kindRSA, crypto.SHA512},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}, kindECDSA, crypto.SHA1},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 1}, kindECDSA, crypto.SHA224},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, kindECDSA, crypto.SHA256},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}, kindECDSA, crypto.SHA384},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}, kindECDSA, crypto.SHA512},
	{oidEd25519, kindEd25519, 0},
}

type scheme struct {
	kind signatureKind
	hash crypto.Hash
	salt int
}

// signatureScheme binds the signature algorithm to the digest algorithm.
func signatureScheme(a pkix.AlgorithmIdentifier, digest crypto.Hash) (scheme, *ruleError) {
	const rule, ref = "signature", "RFC 5652 5.3"
	if a.Algorithm.Equal(oidRSAPSS) {
		return pssScheme(a.Parameters, digest)
	}
	for _, s := range signatureOIDs {
		if !s.oid.Equal(a.Algorithm) {
			continue
		}
		okParams := a.Parameters == nil
		if s.kind == kindRSA {
			okParams = a.HasNullOrNoParameters()
		}
		if !okParams {
			return scheme{}, fail(rule, ref, errs.ErrFormat, "unexpected signature algorithm parameters")
		}
		if s.hash != 0 && s.hash != digest {
			return scheme{}, fail(rule, ref, errs.ErrFormat, "signature and digest algorithms disagree")
		}
		// RFC 8419 3.1: Ed25519 goes with SHA-512.
		if s.kind == kindEd25519 && digest != crypto.SHA512 {
			return scheme{}, fail(rule, "RFC 8419 3.1", errs.ErrFormat, "Ed25519 requires SHA-512 as digest algorithm")
		}
		return scheme{kind: s.kind, hash: digest}, nil
	}
	return scheme{}, fail(rule, ref, errs.ErrUnsupported, "signature algorithm %v not supported", a.Algorithm)
}

// pssScheme reads RSASSA-PSS-params (RFC 4055 3.1).
func pssScheme(params []byte, digest crypto.Hash) (scheme, *ruleError) {
	const rule, ref = "signature", "RFC 4056"
	bad := func() (scheme, *ruleError) {
		return scheme{}, fail(rule, ref, errs.ErrFormat, "malformed RSASSA-PSS parameters")
	}
	e, err := der.Options{MaxDepth: 8}.Decode(params)
	if err != nil || !e.IsUniversal(der.TagSequence) {
		return bad()
	}
	fields, err := e.Children()
	if err != nil {
		return bad()
	}
	// Defaults: SHA-1, MGF1 with SHA-1, 20 octets of salt.
	hash, mgfHash, salt := crypto.SHA1, crypto.SHA1, int64(20)
	last := -1
	for _, f := range fields {
		if f.Class != der.ClassContext || int(f.Tag) <= last || f.Tag > 3 {
			return bad()
		}
		last = int(f.Tag)
		v, err := f.Explicit()
		if err != nil {
			return bad()
		}
		switch f.Tag {
		case 0, 1:
			a, err := pkix.ParseAlgorithmIdentifier(v)
			if err != nil {
				return bad()
			}
			if f.Tag == 1 {
				if !a.Algorithm.Equal(oidMGF1) {
					return scheme{}, fail(rule, ref, errs.ErrUnsupported, "mask generation function not supported")
				}
				inner, err := der.Options{MaxDepth: 8}.Decode(a.Parameters)
				if err != nil {
					return bad()
				}
				if a, err = pkix.ParseAlgorithmIdentifier(inner); err != nil {
					return bad()
				}
			}
			h, ok := digestHash(a)
			if !ok {
				return scheme{}, fail(rule, ref, errs.ErrUnsupported, "RSASSA-PSS hash not supported")
			}
			if f.Tag == 0 {
				hash = h
			} else {
				mgfHash = h
			}
		case 2:
			if !v.IsUniversal(der.TagInteger) {
				return bad()
			}
			if salt, err = v.Int64(); err != nil {
				return bad()
			}
		case 3:
			n, err := v.Int64()
			if !v.IsUniversal(der.TagInteger) || err != nil || n != 1 {
				return bad()
			}
		}
	}
	if hash != digest {
		return scheme{}, fail(rule, ref, errs.ErrFormat, "signature and digest algorithms disagree")
	}
	// crypto/rsa takes one hash for both and reads a salt length of zero as
	// "any", so neither form can be checked exactly.
	if mgfHash != hash || salt <= 0 || salt > 1024 {
		return scheme{}, fail(rule, ref, errs.ErrUnsupported, "RSASSA-PSS parameter combination not supported")
	}
	return scheme{kind: kindPSS, hash: hash, salt: int(salt)}, nil
}

// digests supplies content digests: computed on demand from content held in
// memory, or computed beforehand while the content streamed past.
type digests struct {
	content []byte
	held    bool // content holds all of it
	sums    map[crypto.Hash][]byte
}

func (d *digests) sum(h crypto.Hash) ([]byte, bool) {
	if s, ok := d.sums[h]; ok {
		return s, true
	}
	if !d.held {
		return nil, false
	}
	w := h.New()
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
		res.Signers = append(res.Signers, v.signer(i, si, d, trust))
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
			return res, &SignerError{i, "chain", "RFC 5280 6", errs.Wrap(errs.ErrPolicy, "certificate is "+r.Chain.String(), r.ChainError)}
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

func (v *verifier) signer(index int, si *SignerInfo, d *digests, trust bool) *SignerResult {
	r := &SignerResult{Signer: si}
	if t, ok := si.SigningTime(); ok {
		r.SigningTime = t
	}
	candidates := v.candidates(si)
	if len(candidates) > 0 {
		r.setCertificate(candidates[0])
	}
	reject := func(e *ruleError) *SignerResult {
		r.SignatureError = &SignerError{index, e.rule, e.reference, e.err}
		return r
	}

	hash, ok := digestHash(si.DigestAlgorithm)
	if !ok {
		return reject(fail("digest-algorithm", "RFC 5652 5.3", errs.ErrUnsupported, "digest algorithm %v not supported", si.DigestAlgorithm.Algorithm))
	}
	r.DigestAlgorithm = policy.HashAlgorithm(hash)
	s, e := signatureScheme(si.SignatureAlgorithm, hash)
	if e != nil {
		return reject(e)
	}
	r.RSAPSS = s.kind == kindPSS
	decision := v.policy.Check(r.DigestAlgorithm, policy.Verify, v.at)
	if err := decision.Err(); err != nil {
		return reject(&ruleError{"policy", "policy", err})
	}
	if decision.Verdict == policy.Flagged {
		r.Warnings = append(r.Warnings, decision)
	}

	// signed is what the signature covers: the signed attributes, or the
	// content itself.
	signed := si.SignedAttributesDER()
	if signed == nil {
		// RFC 5652 5.3: signed attributes are required for any content type
		// other than id-data.
		if !v.sd.ContentType.Equal(OIDData) {
			return reject(fail("attributes", "RFC 5652 5.3", errs.ErrFormat, "signed attributes are required for this content type"))
		}
	} else if e := v.checkAttributes(si, hash, d); e != nil {
		return reject(e)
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
func (v *verifier) checkAttributes(si *SignerInfo, hash crypto.Hash, d *digests) *ruleError {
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

	ct, e := one(OIDAttributeContentType, "content-type", "RFC 5652 11.1")
	if e != nil {
		return e
	}
	if t, err := ct.OID(); err != nil || !ct.IsUniversal(der.TagOID) {
		return fail("content-type", "RFC 5652 11.1", errs.ErrFormat, "malformed value")
	} else if !t.Equal(v.sd.ContentType) {
		return fail("content-type", "RFC 5652 11.1", errs.ErrTampered, "does not match the content type of the message")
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
	f, err := p.Children()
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
func checkSigningCertificate(si *SignerInfo, c *pkix.Certificate) *ruleError {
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
			f, err := e.Children()
			if err != nil || len(f) == 0 || !e.IsUniversal(der.TagSequence) {
				return bad
			}
			e = f[0]
		}
		id, err := e.Children()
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
	if e := checkSigningCertificate(si, c); e != nil {
		return none, e
	}
	key, err := c.PublicKey.Key()
	if err != nil {
		return none, &ruleError{rule, ref, err}
	}
	decision := v.policy.CheckKey(key, policy.Verify, v.at)
	if err := decision.Err(); err != nil {
		return none, &ruleError{"policy", "policy", err}
	}

	// sum is the digest of what is signed, for the schemes that sign a digest.
	sum := func() ([]byte, *ruleError) {
		if signed != nil {
			h := s.hash.New()
			h.Write(signed)
			return h.Sum(nil), nil
		}
		if b, ok := d.sum(s.hash); ok {
			return b, nil
		}
		return nil, fail(rule, "RFC 5652 5.1", errs.ErrFormat, "the digest algorithm is not listed ahead of the content")
	}

	valid := false
	switch pub := key.(type) {
	case *rsa.PublicKey:
		if s.kind != kindRSA && s.kind != kindPSS {
			return none, fail(rule, ref, errs.ErrWrongKey, "the certificate key does not fit the signature algorithm")
		}
		digest, e := sum()
		if e != nil {
			return none, e
		}
		if s.kind == kindPSS {
			valid = rsa.VerifyPSS(pub, s.hash, digest, si.Signature, &rsa.PSSOptions{SaltLength: s.salt, Hash: s.hash}) == nil
		} else {
			valid = rsa.VerifyPKCS1v15(pub, s.hash, digest, si.Signature) == nil
		}
	case *ecdsa.PublicKey:
		if s.kind != kindECDSA {
			return none, fail(rule, ref, errs.ErrWrongKey, "the certificate key does not fit the signature algorithm")
		}
		digest, e := sum()
		if e != nil {
			return none, e
		}
		valid = ecdsa.VerifyASN1(pub, digest, si.Signature)
	case ed25519.PublicKey:
		if s.kind != kindEd25519 {
			return none, fail(rule, ref, errs.ErrWrongKey, "the certificate key does not fit the signature algorithm")
		}
		message := signed
		if message == nil {
			if !d.held {
				return none, fail(rule, "RFC 8419 3", errs.ErrUnsupported,
					"Ed25519 without signed attributes needs the whole content: use VerifyBytes or VerifyDetached")
			}
			// Each such check hashes the whole content again, so signers and
			// certificates must not multiply the work without bound.
			if v.direct -= int64(len(d.content)); v.direct < 0 {
				return none, fail(rule, "RFC 8419 3", errs.ErrLimit, "too many signatures directly over this content")
			}
			message = d.content
		}
		valid = ed25519.Verify(pub, message, si.Signature)
	default:
		return none, fail(rule, ref, errs.ErrUnsupported, "key type not supported")
	}
	if !valid {
		return none, fail(rule, ref, errs.ErrTampered, "the signature is not valid for this key")
	}
	return decision, nil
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
// signer used Ed25519 without signed attributes, which signs the content
// itself; that case holds it, up to the MaxContentSize limit.
func (sd *SignedData) VerifyDetached(content io.Reader, opts *VerifyOptions) (*Result, error) {
	if !sd.Detached {
		return nil, malformed("call: the message carries its own content, use Verify")
	}
	v := newVerifier(opts)
	d := &digests{sums: map[crypto.Hash][]byte{}}
	hold := false
	var hashes hashSet
	for _, si := range sd.Signers {
		h, ok := digestHash(si.DigestAlgorithm)
		if !ok {
			continue // reported for that signer
		}
		hashes.add(h)
		if si.signedAttrs == nil && si.SignatureAlgorithm.Algorithm.Equal(oidEd25519) {
			hold = true
		}
	}
	w := hashes.writer()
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
