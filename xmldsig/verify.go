package xmldsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/internal/trust"
	"recursiveai.org/go/onecrypto/internal/xmltree"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

// ChainStatus says whether a signer's certificate is trusted, as in
// [cms.SignerResult].
type ChainStatus = cms.ChainStatus

// The chain statuses.
const (
	ChainNotChecked = cms.ChainNotChecked
	ChainUntrusted  = cms.ChainUntrusted
	ChainUnknown    = cms.ChainUnknown
	ChainTrusted    = cms.ChainTrusted
	// ChainRevocationUnknown is a chain that holds in all but a required
	// revocation status.
	ChainRevocationUnknown = cms.ChainRevocationUnknown
)

// RevocationStatus says what is known about revocation.
type RevocationStatus = cms.RevocationStatus

// The revocation statuses.
const (
	RevocationUnknown = cms.RevocationUnknown
	RevocationGood    = cms.RevocationGood
	RevocationRevoked = cms.RevocationRevoked
)

// VerifyOptions says what to trust and what to require. The zero value trusts
// nothing: set Keys, Roots or SignatureOnly.
type VerifyOptions struct {
	// Keys are public keys the caller trusts: a signature made with one of
	// them needs no certificate chain.
	Keys []crypto.PublicKey
	// Roots are the trust anchors for signer certificates.
	Roots []*x509.Certificate
	// PKIXRoots is Roots in the form that also holds keys crypto/x509 cannot.
	// Setting both gives an error matching onecrypto.ErrFormat.
	PKIXRoots []*pkix.Certificate
	// Intermediates are untrusted certificates that may complete a chain, in
	// addition to those in KeyInfo.
	Intermediates []*x509.Certificate
	// PKIXIntermediates is Intermediates in the other form; set one of them.
	PKIXIntermediates []*pkix.Certificate
	// Certificates are candidates for the signer certificate, besides those in
	// KeyInfo. Naming one does not trust it.
	Certificates []*x509.Certificate
	// PKIXCertificates is Certificates in the other form; set one of them.
	PKIXCertificates []*pkix.Certificate
	// CRLs and OCSP are revocation data for the chains. Nothing is fetched,
	// and what the document itself carries is not read: package ades does.
	// A revoked certificate is never trusted.
	CRLs []*pkix.CRL
	OCSP []*pkix.OCSPBasicResponse
	// Revocation says which certificates must have a known status to be
	// trusted. The zero value, validate.RequireAll, asks it of every
	// certificate below the root. A signature for which nothing but that is
	// missing has Chain ChainRevocationUnknown, and the error matches
	// validate.ErrRevocationUnknown.
	Revocation validate.Scope
	// AllowUnknownRevocation trusts a chain although there is no data to
	// settle a status that Revocation requires. The result still says
	// RevocationUnknown. It does not cover data the caller supplied that could
	// not be read: that may revoke (see validate.Revocation.Unread). Revocation
	// data a document carries is not read at all: whoever wrote it could have
	// left it out, so it proves nothing.
	AllowUnknownRevocation bool
	// PathLimits bounds path validation; zero fields mean the defaults of
	// validate.Limits.
	PathLimits validate.Limits
	// SignatureOnly checks the signatures and decides no trust. Success then
	// says nothing about who signed: anyone can put a key in KeyInfo.
	SignatureOnly bool
	// Time is the instant at which certificates and algorithms are judged.
	// Zero means now.
	Time time.Time
	// KeyUsages lists the extended key usages of which a signer's chain must
	// allow one. Empty means any.
	KeyUsages []x509.ExtKeyUsage
	// Policy judges algorithms and keys. Nil means policy.Standard.
	Policy *policy.Policy

	// MustCover lists elements of the verified document that every signature
	// must sign, as [Signature.Covers] defines it.
	MustCover []Element
	// MustCoverRoot requires every signature to sign the root element of the
	// document with all its content, apart from Signature elements the
	// transforms leave out. Set it when the whole document is what is signed: a
	// nil error alone does not say which content is. Unlike MustCover it also
	// serves the package function [Verify].
	MustCoverRoot bool
	// AllowBrokenManifests accepts a signature whose Manifest lists a
	// reference that does not check out. XML Signature leaves that judgement
	// to the application (section 5.1): the outcome of each entry is in
	// [Signature.Manifests].
	AllowBrokenManifests bool

	// Resolver reads external references. Without it they fail.
	Resolver Resolver
	// Transforms implements further transforms, by algorithm URI. The built-in
	// ones cannot be replaced.
	Transforms map[string]TransformFunc
	// Budget, when set, is what this call shares with others, in place of
	// bounds of its own.
	Budget *Budget
}

// Budget lets several calls share the bounds that [Limits] puts on one: the
// octets digested and canonicalized (MaxDigested), and the content of Manifest
// entries held in Reference.Data (MaxSize). Without it each call has its own.
// A Budget is not safe for concurrent use.
type Budget struct{ digested, held int64 }

// NewBudget returns a budget of the sizes l gives, with its defaults.
func NewBudget(l Limits) *Budget {
	l = l.withDefaults()
	return &Budget{l.MaxDigested, l.MaxSize}
}

// Charge takes n octets of digesting from the budget, for work the caller does
// on the same content. It returns an error matching onecrypto.ErrLimit when
// more has been taken than the budget held.
func (b *Budget) Charge(n int64) error {
	if b.digested >= 0 {
		b.digested -= max(n, 0)
	}
	if b.digested < 0 {
		return limited("digested octets")
	}
	return nil
}

// Exhausted reports whether more was asked of the budget than it held.
func (b *Budget) Exhausted() bool { return b.digested < 0 }

// Reference is what was found out about one reference.
type Reference struct {
	ID, URI, Type string
	// Transforms lists the transform algorithms in order.
	Transforms      []string
	DigestAlgorithm policy.Algorithm

	// Element is the signed element of a same-document reference, as a view
	// that shows only what is signed. It is the zero Element when the
	// reference is external, when a transform turned the nodes into other
	// octets (then only Data is signed), and unless Valid.
	Element Element
	// WholeDocument is true when Element stands for the whole document rather
	// than a part of it.
	WholeDocument bool
	// External is true when the content came from the Resolver.
	External bool
	// Data is exactly the octets that were digested. It is nil unless Valid,
	// when the content was streamed, and for Manifest entries once those of a
	// call, or of a shared [Budget], hold Limits.MaxSize octets together.
	Data []byte
	// Size is the number of octets digested.
	Size int64
	// nodes is the node-set the transforms left, when canonicalizing it was
	// the last step.
	nodes *nodeSet
	doc   *Document

	Valid bool
	// Err says why Valid is false. It is nil when the reference was not
	// looked at because something before it failed.
	Err error
}

// Octets returns what the transforms of a valid reference yield, with a node-set
// turned into octets by the canonicalization method given instead of the
// implicit Canonical XML 1.0. Where the transforms end in octets, the result
// is Data, whatever the method. XAdES archive time-stamps are computed this way
// (ETSI EN 319 132-1 section 5.5.2.2).
func (r *Reference) Octets(methodURI string) ([]byte, error) {
	m, err := method(methodURI, nil)
	if err != nil {
		return nil, err
	}
	if r == nil || !r.Valid {
		return nil, formatError("the reference was not verified")
	}
	if r.nodes == nil {
		if r.Data == nil && r.Size > 0 {
			return nil, unsupported("the content is not held")
		}
		return slices.Clone(r.Data), nil
	}
	p := processor{doc: r.doc, budget: r.doc.limits.MaxDigested}
	return p.canonicalize(r.nodes, m)
}

// Manifest is a Manifest element covered by the signature, with the outcome of
// its references (XML Signature 1.1 section 5.1).
type Manifest struct {
	Element    Element
	ID         string
	References []*Reference
}

// Signature is what was found out about one Signature element.
type Signature struct {
	// Element is the Signature element itself. Only what References cover is
	// signed: not KeyInfo, and no Object unless a reference names it.
	Element Element
	ID      string

	CanonicalizationMethod string
	// Method is the SignatureMethod algorithm URI.
	Method string
	// KeyAlgorithm is empty until a key has verified the signature.
	KeyAlgorithm policy.Algorithm
	// RSAPSS is true for an RSASSA-PSS signature.
	RSAPSS bool
	// SignedInfo is the canonical SignedInfo, the octets that were signed.
	SignedInfo []byte
	// Value is the signature value.
	Value []byte

	// Valid is true when the signature value and every reference of SignedInfo
	// check out under the policy, and every Manifest entry unless
	// AllowBrokenManifests.
	Valid bool
	// Err is an *Err saying why Valid is false.
	Err error
	// References has one entry per reference of SignedInfo, in order.
	References []*Reference
	Manifests  []*Manifest

	// Key is the key that verified the signature value.
	Key crypto.PublicKey
	// CallerKey is true when Key is one of VerifyOptions.Keys.
	CallerKey bool
	// Certificate is the certificate of Key. It is nil for a bare key and when
	// crypto/x509 cannot read the certificate, as with Brainpool keys.
	Certificate *x509.Certificate
	// PKIXCertificate is the same certificate as received, nil for a bare key.
	PKIXCertificate *pkix.Certificate

	// Warnings lists weak or deprecated algorithms that were accepted.
	Warnings []policy.Decision

	Chain ChainStatus
	// ChainError says why Chain is not ChainTrusted.
	ChainError error
	// Chains holds the verified path, leaf first. It is empty when the chain is
	// not trusted, or when crypto/x509 cannot represent one of its
	// certificates: PathReport has it then.
	Chains [][]*x509.Certificate
	// Revocation is the worst status of the certificates below the anchor.
	Revocation RevocationStatus
	// PathReport is the path validator's account of the chain, nil when no
	// trust was decided.
	PathReport *validate.Report
}

// Trusted reports whether the signature is valid and was made with a key the
// caller named or a certificate that chains to one of the roots.
func (s *Signature) Trusted() bool {
	return s != nil && s.Valid && (s.CallerKey || s.Chain == ChainTrusted)
}

// Covers reports whether a valid signature signs the element with all its
// content, apart from Signature elements inside it that the transforms leave
// out: read it through [Reference.Element] to not see those. It says nothing
// about where in the document the element is, or who signed; see
// [Signature.Trusted].
func (s *Signature) Covers(e Element) bool {
	if s == nil || !s.Valid || e.IsZero() {
		return false
	}
	covers := func(refs []*Reference) bool {
		return slices.ContainsFunc(refs, func(r *Reference) bool {
			if !r.Valid || r.Element.IsZero() || r.Element.doc != e.doc {
				return false
			}
			for n := e.node; n != nil; n = n.Parent {
				if r.Element.hidden(n) {
					return false
				}
			}
			return e.node.Within(r.Element.node)
		})
	}
	return covers(s.References) || slices.ContainsFunc(s.Manifests, func(m *Manifest) bool { return covers(m.References) })
}

// Result is the outcome of verifying a document.
type Result struct {
	// Document is the parsed document the elements of the result belong to.
	Document   *Document
	Signatures []*Signature
}

// Error is the reason a signature was not accepted.
type Error struct {
	// Signature is the index in Result.Signatures.
	Signature int
	// Reference is the index of the reference of SignedInfo that failed, or
	// -1.
	Reference int
	// Rule names the check that failed, for example "digest".
	Rule string
	// Clause is where the rule comes from.
	Clause string
	// Err carries the detail and matches one of the onecrypto error
	// categories.
	Err error
}

func (e *Error) Error() string {
	s := "xmldsig: signature " + strconv.Itoa(e.Signature)
	if e.Reference >= 0 {
		s += ", reference " + strconv.Itoa(e.Reference)
	}
	return s + ": " + e.Rule + " (" + e.Clause + "): " + e.Err.Error()
}

// Unwrap returns the detail.
func (e *Error) Unwrap() error { return e.Err }

var (
	// ErrNoSignatures is returned for a document without a Signature element.
	// Nothing was verified. It matches onecrypto.ErrFormat.
	ErrNoSignatures = errs.New(errs.ErrFormat, "xmldsig: the document has no signature, nothing was verified")
	// ErrNoTrustAnchors is returned when no key can be tried because the
	// options name no Keys and no Roots and do not set SignatureOnly. It is
	// validate.ErrNoTrustAnchors and matches onecrypto.ErrPolicy.
	ErrNoTrustAnchors = validate.ErrNoTrustAnchors
	// ErrNotCovered is returned when an element of VerifyOptions.MustCover is
	// not signed. It matches onecrypto.ErrTampered.
	ErrNotCovered = errs.New(errs.ErrTampered, "xmldsig: an element that must be signed is not")
)

// Verify parses a document with the default limits and verifies its
// signatures. See [Document.Verify].
func Verify(data []byte, opts *VerifyOptions) (*Result, error) {
	d, err := Parse(data, Limits{})
	if err != nil {
		return nil, err
	}
	return d.Verify(opts)
}

// Verify checks every signature that [Document.Signatures] lists. The error is
// nil only when there is at least one, each is valid and, unless
// SignatureOnly, trusted, and each covers every element of MustCover, and the
// root with MustCoverRoot. The
// result is returned with the error whenever the signatures were looked at.
func (d *Document) Verify(opts *VerifyOptions) (*Result, error) {
	nodes := d.signatures(false)
	if len(nodes) == 0 {
		return &Result{Document: d}, ErrNoSignatures
	}
	return d.verify(nodes, opts)
}

// VerifySignature is Verify for one Signature element, which may be one inside
// another signature.
func (d *Document) VerifySignature(s Element, opts *VerifyOptions) (*Result, error) {
	if s.doc != d || !isDS(s.node, "Signature") {
		return nil, formatError("not a Signature element of this document")
	}
	return d.verify([]*xmltree.Node{s.node}, opts)
}

type verifier struct {
	opts   VerifyOptions
	policy *policy.Policy
	at     time.Time
	limits Limits
	p      processor
	// entries counts the Manifest references of all signatures.
	entries int
	// roots, intermediates and extra are the caller's certificates, read once.
	roots, intermediates, extra []*pkix.Certificate
	// paths is what path validations share, over all signatures.
	paths  *validate.Budget
	budget *Budget
}

func (d *Document) verify(nodes []*xmltree.Node, opts *VerifyOptions) (*Result, error) {
	v := &verifier{limits: d.limits}
	if opts != nil {
		v.opts = *opts
	}
	v.policy = v.opts.Policy
	if v.policy == nil {
		v.policy = stdpolicy.Get()
	}
	v.at = v.opts.Time
	if v.at.IsZero() {
		v.at = time.Now()
	}
	res := &Result{Document: d}
	var err error
	if v.roots, err = trust.Certificates("Roots", v.opts.Roots, v.opts.PKIXRoots); err != nil {
		return res, err
	}
	if v.intermediates, err = trust.Certificates("Intermediates", v.opts.Intermediates, v.opts.PKIXIntermediates); err != nil {
		return res, err
	}
	if v.extra, err = trust.Certificates("Certificates", v.opts.Certificates, v.opts.PKIXCertificates); err != nil {
		return res, err
	}
	if len(v.opts.Keys) == 0 && len(v.roots) == 0 && !v.opts.SignatureOnly {
		return res, ErrNoTrustAnchors
	}
	if len(nodes) > v.limits.MaxSignatures {
		return res, limited("signature count")
	}
	v.budget = v.opts.Budget
	if v.budget == nil {
		v.budget = NewBudget(d.limits)
	}
	v.p = processor{doc: d, resolve: v.opts.Resolver, transforms: v.opts.Transforms, budget: v.budget.digested}
	v.paths = validate.NewBudget(v.opts.PathLimits.MaxSignatures, v.opts.PathLimits.MaxSearchSteps)
	for i, n := range nodes {
		res.Signatures = append(res.Signatures, v.signature(i, n))
		v.budget.digested = v.p.budget
	}
	for _, s := range res.Signatures {
		if !s.Valid {
			return res, s.Err
		}
	}
	// Trust is judged before coverage, and coverage before a revocation status
	// that is merely unknown, which must be all that is wrong when reported.
	var unchecked error
	for i, s := range res.Signatures {
		if !v.opts.SignatureOnly && !s.Trusted() {
			err := &Error{i, -1, "chain", "RFC 5280 section 6", errs.Wrap(errs.ErrPolicy, "certificate is "+s.Chain.String(), s.ChainError)}
			if s.Chain != ChainRevocationUnknown {
				return res, err
			}
			if unchecked == nil {
				unchecked = err
			}
		}
	}
	for i, s := range res.Signatures {
		must := v.opts.MustCover
		if v.opts.MustCoverRoot {
			must = append(slices.Clip(must), d.Root())
		}
		for _, e := range must {
			if !s.Covers(e) {
				return res, &Error{i, -1, "coverage", "XML Signature 1.1 section 8.1", ErrNotCovered}
			}
		}
	}
	return res, unchecked
}

type candidate struct {
	key    crypto.PublicKey
	cert   *x509.Certificate
	full   *pkix.Certificate
	caller bool
}

// readCertificate reads a certificate with crypto/x509 and, for those it cannot
// read or whose key it has no type for, with pkix. The result is nil when
// neither gives a key.
func readCertificate(der []byte) *candidate {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		c = nil
	}
	full, err := pkix.ParseCertificate(der, nil)
	if err != nil {
		if c == nil || c.PublicKey == nil {
			return nil
		}
		return &candidate{key: c.PublicKey, cert: c}
	}
	if c != nil && c.PublicKey != nil {
		return &candidate{key: c.PublicKey, cert: c, full: full}
	}
	key, err := full.PublicKey.Key()
	if err != nil {
		return nil
	}
	return &candidate{key: key, cert: c, full: full}
}

// maxCandidates bounds the certificates taken from one KeyInfo.
const maxCandidates = 8

// candidates returns the keys to try and the certificates of KeyInfo, which
// may complete a path.
func (v *verifier) candidates(s *signature) (out []candidate, fromKeyInfo []*pkix.Certificate) {
	for _, k := range v.opts.Keys {
		out = append(out, candidate{key: k, caller: true})
	}
	if len(v.roots) == 0 && !v.opts.SignatureOnly {
		return out, nil
	}
	for _, c := range v.extra {
		if read := readCertificate(c.Raw); read != nil {
			out = append(out, *read)
		}
	}
	for _, der := range certificatesDER(s.keyInfo, maxCandidates) {
		read := readCertificate(der)
		if read == nil {
			continue
		}
		out = append(out, *read)
		if read.full != nil {
			fromKeyInfo = append(fromKeyInfo, read.full)
		}
	}
	return out, fromKeyInfo
}

func (v *verifier) warn(r *Signature, d policy.Decision) {
	if d.Verdict == policy.Flagged && !slices.ContainsFunc(r.Warnings, func(w policy.Decision) bool { return w.Algorithm == d.Algorithm }) {
		r.Warnings = append(r.Warnings, d)
	}
}

func (v *verifier) signature(index int, n *xmltree.Node) *Signature {
	d := v.p.doc
	r := &Signature{Element: d.element(n)}
	s, e := v.parseSignature(n)
	r.ID, r.CanonicalizationMethod, r.Method, r.Value = s.id, s.c14n, s.algorithm, s.value
	r.RSAPSS = s.scheme.kind == kindPSS
	for _, ref := range s.references {
		out := &Reference{ID: ref.id, URI: ref.uri, Type: ref.typ}
		for _, t := range ref.transforms {
			out.Transforms = append(out.Transforms, t.algorithm)
		}
		r.References = append(r.References, out)
	}
	reject := func(reference int, e *ruleError) *Signature {
		r.Err = &Error{index, reference, e.rule, e.clause, e.err}
		if reference >= 0 {
			r.References[reference].Err = r.Err
		}
		return r
	}
	if e != nil {
		return reject(-1, e)
	}

	// Everything that needs no content and no key comes first.
	for i, ref := range s.references {
		if e := v.checkReference(ref); e != nil {
			return reject(i, e)
		}
		decision := v.policy.Check(policy.HashAlgorithm(ref.hash), policy.UseVerify, v.at)
		r.References[i].DigestAlgorithm = decision.Algorithm
		if err := decision.Err(); err != nil {
			return reject(i, &ruleError{"policy", "policy", err})
		}
		v.warn(r, decision)
	}
	if !s.scheme.eddsa() {
		decision := v.policy.Check(policy.HashAlgorithm(s.scheme.hash), policy.UseVerify, v.at)
		if err := decision.Err(); err != nil {
			return reject(-1, &ruleError{"policy", "policy", err})
		}
		v.warn(r, decision)
	}

	const clause = "XML Signature 1.1 section 3.2.2"
	signed, err := d.tree.Canonicalize(xmltree.Subset{Apex: s.signedInfo}, s.method, &v.p.budget)
	if err != nil {
		return reject(-1, &ruleError{"canonicalization", clause, err})
	}
	r.SignedInfo = signed

	// The signature value is checked before the references, so that only what
	// a key holder wrote gets to name resources and transforms.
	candidates, fromKeyInfo := v.candidates(s)
	if len(candidates) == 0 {
		return reject(-1, &ruleError{"signer-key", clause, errs.New(errs.ErrWrongKey, "xmldsig: no key or certificate to check the signature with")})
	}
	var first *ruleError
	warnings := slices.Clip(r.Warnings)
	// kept is the result under the certificate reported so far.
	var kept *Signature
	for _, c := range candidates {
		decision, e := v.checkValue(s.scheme, signed, s.value, c.key)
		if e != nil {
			if first == nil {
				first = e
			}
			continue
		}
		r.Key, r.Certificate, r.CallerKey = c.key, c.cert, c.caller
		r.PKIXCertificate = c.full
		r.KeyAlgorithm, r.Warnings = decision.Algorithm, warnings
		v.warn(r, decision)
		if !c.caller && len(v.roots) > 0 {
			v.checkChain(r, fromKeyInfo)
			// Anyone can add a certificate with the same key. Only one that
			// tells more may take the place of the one before.
			if kept != nil && !replaces(r, kept) {
				r.Key, r.Certificate, r.PKIXCertificate, r.CallerKey = kept.Key, kept.Certificate, kept.PKIXCertificate, kept.CallerKey
				r.KeyAlgorithm, r.Warnings = kept.KeyAlgorithm, kept.Warnings
				r.Chain, r.ChainError, r.Chains, r.Revocation, r.PathReport = kept.Chain, kept.ChainError, kept.Chains, kept.Revocation, kept.PathReport
			}
			snapshot := *r
			kept = &snapshot
		}
		// Another candidate may be the trusted one.
		if v.opts.SignatureOnly || r.CallerKey || r.Chain == ChainTrusted {
			break
		}
	}
	if r.Key == nil {
		return reject(-1, first)
	}

	for i, ref := range s.references {
		if e := v.reference(ref, n, r.References[i]); e != nil {
			return reject(i, e)
		}
	}
	if e := v.manifests(index, r, n); e != nil {
		return reject(-1, e)
	}
	r.Valid = true
	return r
}

// reference dereferences, digests and compares one reference.
func (v *verifier) reference(ref *reference, sig *xmltree.Node, out *Reference) *ruleError {
	const clause = "XML Signature 1.1 section 3.2.1"
	got, err := v.p.process(ref, sig)
	if err != nil {
		return &ruleError{"dereference", "XML Signature 1.1 section 4.4.3.2", err}
	}
	out.External, out.Size = got.external, got.size
	if subtle.ConstantTimeCompare(got.sum, ref.value) != 1 {
		return &ruleError{"digest", clause, errs.New(errs.ErrTampered, "xmldsig: the content does not match the signed digest")}
	}
	out.Valid, out.Data = true, got.data
	out.nodes, out.doc = got.nodes, v.p.doc
	if s := got.set; s != nil {
		apex := s.apex
		if apex == nil {
			apex, out.WholeDocument = v.p.doc.tree.Root, true
		}
		out.Element = v.p.doc.element(apex)
		if len(s.exclude) > 0 {
			out.Element.view = &view{s.exclude}
		}
	}
	return nil
}

// manifests checks the entries of the Manifest elements that a reference of
// SignedInfo signs, directly or as children of a signed Object.
func (v *verifier) manifests(index int, r *Signature, sig *xmltree.Node) *ruleError {
	const clause = "XML Signature 1.1 section 5.1"
	seen := map[*xmltree.Node]bool{}
	var found []Element
	for _, ref := range r.References {
		e := ref.Element
		if e.IsZero() {
			continue
		}
		list := []Element{e}
		if isDS(e.node, "Object") {
			list = e.Children()
		}
		for _, m := range list {
			if isDS(m.node, "Manifest") && !seen[m.node] {
				seen[m.node] = true
				found = append(found, m)
			}
		}
	}
	// The failure reported for the signature is the gravest one: a Manifest
	// that is not well formed, then an entry that does not match, then one that
	// could not be checked.
	var failed *ruleError
	rank := 0
	worse := func(e *ruleError, r int) {
		if r > rank {
			failed, rank = e, r
		}
	}
	for _, m := range found {
		id, _ := attribute(m.node, "Id")
		out := &Manifest{Element: m, ID: id}
		r.Manifests = append(r.Manifests, out)
		kids, e := children(m.node)
		if e == nil && len(kids) == 0 {
			e = broken("structure", clause, "empty Manifest")
		}
		if e != nil {
			worse(e, 3)
		}
		for _, k := range kids {
			if !isDS(k, "Reference") {
				worse(broken("structure", clause, "unexpected element in Manifest"), 3)
				break
			}
			if v.entries++; v.entries > v.limits.MaxManifestReferences {
				return &ruleError{"limits", clause, limited("manifest reference count")}
			}
			ref, pe := v.parseReference(k)
			entry := &Reference{ID: ref.id, URI: ref.uri, Type: ref.typ}
			for _, t := range ref.transforms {
				entry.Transforms = append(entry.Transforms, t.algorithm)
			}
			out.References = append(out.References, entry)
			if pe == nil {
				pe = v.checkReference(ref)
			}
			if pe == nil {
				decision := v.policy.Check(policy.HashAlgorithm(ref.hash), policy.UseVerify, v.at)
				entry.DigestAlgorithm = decision.Algorithm
				if err := decision.Err(); err != nil {
					pe = &ruleError{"policy", "policy", err}
				} else {
					v.warn(r, decision)
					pe = v.reference(ref, sig, entry)
					// Entries may name one large part many times over.
					if n := int64(len(entry.Data)); n > v.budget.held {
						entry.Data = nil
					} else {
						v.budget.held -= n
					}
				}
			}
			if pe != nil {
				entry.Err = &Error{index, -1, pe.rule, pe.clause, pe.err}
				r := 1
				if errors.Is(pe.err, errs.ErrTampered) {
					r = 2
				}
				worse(&ruleError{"manifest", clause, pe.err}, r)
			}
		}
		// Running out of budget is not a fault of one entry.
		if v.p.budget < 0 {
			return &ruleError{"limits", clause, limited("digested octets")}
		}
	}
	if v.opts.AllowBrokenManifests {
		return nil
	}
	return failed
}

// checkValue judges the key and verifies the signature value over the
// canonical SignedInfo.
func (v *verifier) checkValue(s scheme, signed, value []byte, key crypto.PublicKey) (policy.Decision, *ruleError) {
	const rule, clause = "signature-value", "XML Signature 1.1 section 6.4"
	var none policy.Decision
	fits, valid := checkSignature(s, signed, value, key)
	if !fits {
		return none, &ruleError{rule, clause, errs.New(errs.ErrWrongKey, "xmldsig: the key does not fit the signature algorithm")}
	}
	decision := v.policy.CheckKey(key, policy.UseVerify, v.at)
	if err := decision.Err(); err != nil {
		return none, &ruleError{"policy", "policy", err}
	}
	if !valid {
		return none, &ruleError{rule, clause, errs.New(errs.ErrTampered, "xmldsig: the signature value is not valid for this key")}
	}
	return decision, nil
}

// checkSignature reports whether the key is of the kind the scheme needs, and
// whether the value verifies.
func checkSignature(s scheme, signed, value []byte, key crypto.PublicKey) (fits, valid bool) {
	digest := func() []byte {
		h := s.hash.New()
		h.Write(signed)
		return h.Sum(nil)
	}
	switch pub := key.(type) {
	case *rsa.PublicKey:
		switch {
		case pub == nil || pub.N == nil:
		case s.kind == kindRSA:
			return true, rsa.VerifyPKCS1v15(pub, s.hash, digest(), value) == nil
		case s.kind == kindPSS:
			return true, rsa.VerifyPSS(pub, s.hash, digest(), value, &rsa.PSSOptions{SaltLength: s.salt, Hash: s.hash}) == nil
		}
	case ed448.PublicKey:
		if s.kind == kindEd448 && len(pub) == ed448.PublicKeySize {
			return true, ed448.Verify(pub, signed, value)
		}
	case *brainpool.PublicKey:
		if s.kind == kindECDSA && pub != nil && pub.Curve() != nil {
			n := pub.Curve().Size()
			return true, len(value) == 2*n && brainpool.Verify(pub, digest(), value[:n], value[n:])
		}
	case *ecdsa.PublicKey:
		if s.kind == kindECDSA && pub != nil && pub.Curve != nil {
			// Section 6.4.3: r and s, each as long as the order of the curve.
			n := (pub.Curve.Params().N.BitLen() + 7) / 8
			return true, len(value) == 2*n &&
				ecdsa.Verify(pub, digest(), new(big.Int).SetBytes(value[:n]), new(big.Int).SetBytes(value[n:]))
		}
	case ed25519.PublicKey:
		if s.kind == kindEd25519 && len(pub) == ed25519.PublicKeySize {
			return true, ed25519.Verify(pub, signed, value)
		}
	}
	return false, false
}

// replaces reports whether what was found under another certificate says more
// than what was found before, as in package cms. When nothing signed names the
// certificate of a signer, a revoked certificate for the same key makes the
// signer revoked.
func replaces(next, kept *Signature) bool {
	if kept.Revocation == RevocationRevoked {
		return next.Chain == ChainTrusted && next.Revocation == RevocationGood
	}
	return next.Chain == ChainTrusted || next.Revocation == RevocationRevoked ||
		next.Chain == ChainRevocationUnknown && kept.Chain != ChainTrusted
}

// checkChain fills in the trust part of r.
func (v *verifier) checkChain(r *Signature, fromKeyInfo []*pkix.Certificate) {
	r.Chain, r.Chains, r.ChainError = ChainUntrusted, nil, nil
	r.Revocation, r.PathReport = RevocationUnknown, nil
	c := r.PKIXCertificate
	if c == nil {
		r.Chain, r.ChainError = ChainUnknown, errs.New(errs.ErrUnsupported, "xmldsig: the certificate cannot be read for path building")
		return
	}
	// RFC 5280 section 4.2.1.3: a key usage extension must allow signing.
	// The path of a certificate that may not sign is built all the same: a
	// revocation must be reported whatever else is wrong.
	var unfit error
	if usage, present, err := c.KeyUsage(); err != nil || present && usage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		unfit = errs.New(errs.ErrPolicy, "xmldsig: the key usage of the certificate does not allow signing")
	}
	report := trust.Validate(c, &validate.Options{
		Anchors:       validate.Anchors(v.roots...),
		Intermediates: slices.Concat(v.intermediates, fromKeyInfo),
		Time:          v.at,
		CRLs:          v.opts.CRLs,
		OCSP:          v.opts.OCSP,
		Revocation:    v.opts.Revocation,

		AllowUnknownRevocation: v.opts.AllowUnknownRevocation,
		Policy:                 v.policy,
		Limits:                 v.opts.PathLimits,
		Budget:                 v.paths,
	}, v.opts.KeyUsages)
	r.PathReport, r.Revocation = report, report.Revocation
	if unfit != nil {
		r.ChainError = unfit
		return
	}
	if err := report.Err(); err != nil {
		switch {
		case errors.Is(err, validate.ErrRevocationUnknown):
			r.Chain = ChainRevocationUnknown
		case report.Verdict == validate.Indeterminate:
			r.Chain = ChainUnknown
		}
		r.ChainError = errs.Wrap(errs.ErrPolicy, "xmldsig: certificate not trusted", err)
		return
	}
	r.Chain = ChainTrusted
	path := make([]*x509.Certificate, 0, len(report.Chain))
	for _, member := range report.Chain {
		if member.Certificate == nil {
			return
		}
		x, err := member.Certificate.X509()
		if err != nil {
			return
		}
		path = append(path, x)
	}
	r.Chains = [][]*x509.Certificate{path}
}
