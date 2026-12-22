package ades

import (
	"context"
	"crypto"
	"slices"

	"recursiveai.org/go/onecrypto/xmldsig"
)

// AugmentOptions says how to raise signatures to a level.
type AugmentOptions struct {
	// Timestamper is needed to add a time-stamp.
	Timestamper Timestamper
	// Validation holds the trust anchors, certificates and revocation data,
	// and what is needed to read what the signature signs. LevelLT and above
	// need Roots and revocation data for every certificate below them.
	Validation VerifyOptions
	// Renew adds a further archive time-stamp to a signature that already has
	// one. It applies to LevelLTA.
	Renew bool
	// SignatureID raises only the signature with this Id. Empty means every
	// signature of the document.
	SignatureID string
	// CanonicalizationMethod of new time-stamps. Empty means exclusive
	// canonicalization.
	CanonicalizationMethod string
	// TimestampHash is the hash of the time-stamp requests. Zero means
	// SHA-256.
	TimestampHash crypto.Hash
}

type augmenter struct {
	ctx    context.Context
	opts   AugmentOptions
	verify VerifyOptions
	doc    *xmldsig.Document
	index  int
	// given is the evidence of the caller.
	given *evidence
}

// AugmentXAdES raises the XAdES signatures of a document to a level and
// returns the new document. Only unsigned properties are added: no other octet
// changes. A signature that already has the level is left as it is.
//
// The signature must be sound and, for LevelLT and above, its certificate and
// those of the time-stamps must chain to a root with revocation data for each.
// When the level cannot be reached the error says so, matching
// [ErrValidationData] when data is missing, and nothing is returned.
func AugmentXAdES(ctx context.Context, data []byte, level Level, opts *AugmentOptions) ([]byte, error) {
	a := &augmenter{ctx: ctx}
	if opts != nil {
		a.opts = *opts
	}
	a.verify = a.opts.Validation.clone()
	a.verify.AllowUnknownRevocation = false
	// What is added must hold from what the signature carries.
	a.verify.Process, a.verify.Proofs = ProcessAutomatic, nil
	if a.opts.CanonicalizationMethod == "" {
		a.opts.CanonicalizationMethod = xmldsig.ExclusiveC14N
	}
	if a.opts.TimestampHash == 0 {
		a.opts.TimestampHash = crypto.SHA256
	}
	if level < LevelT || level > LevelLTA {
		return nil, unsupported("signatures are raised to B-T, B-LT or B-LTA")
	}
	if level > LevelT && len(a.verify.Roots) == 0 && a.verify.TrustedLists == nil {
		return nil, ErrValidationData
	}
	given, err := callerEvidence(&a.verify)
	if err != nil {
		return nil, err
	}
	a.given = given
	d, err := xmldsig.Parse(data, a.verify.Limits)
	if err != nil {
		return nil, err
	}
	a.doc = d
	before := d.Signatures()
	if len(before) == 0 {
		return nil, ErrNoSignatures
	}
	if len(before) > 64 {
		return nil, limited("signature count")
	}
	// The signature time, and with it the evidence time, moves as time-stamps
	// are made, so the clock of the options must not predate them.
	sound := make([]bool, len(before))
	budget := xmldsig.NewBudget(a.verify.Limits)
	for i, s := range before {
		sound[i] = examine(d, s, &a.verify, a.given, budget).out.Integrity == Passed
	}
	found := false
	for i, s := range before {
		if id, _ := s.Attr("", "Id"); a.opts.SignatureID != "" && id != a.opts.SignatureID {
			continue
		}
		found = true
		a.index = i
		if err := a.raise(level); err != nil {
			return nil, err
		}
	}
	if !found {
		return nil, formatError("no signature has this Id")
	}
	// Nothing that held may be broken by what was added.
	budget = xmldsig.NewBudget(a.verify.Limits)
	for i, s := range a.doc.Signatures() {
		if i < len(sound) && sound[i] && examine(a.doc, s, &a.verify, a.given, budget).out.Integrity != Passed {
			return nil, unsupported("augmenting would break a signature of the document")
		}
	}
	return a.doc.Bytes(), nil
}

// examine verifies the signature being raised, as the document is now.
func (a *augmenter) examine() *examination {
	o := a.verify
	if a.opts.Validation.Time.IsZero() {
		o = a.opts.Validation.clone()
		o.AllowUnknownRevocation = false
		o.Process, o.Proofs = ProcessAutomatic, nil
	}
	return examine(a.doc, a.doc.Signatures()[a.index], &o, a.given, xmldsig.NewBudget(o.Limits))
}

func (a *augmenter) raise(level Level) error {
	c := a.examine()
	if c.out.Integrity != Passed || c.out.SigningCertificate != Passed || c.out.Indication == TotalFailed || c.props.signed.IsZero() {
		if c.err != nil {
			return &VerifyError{a.index, c.out.Indication, c.out.SubIndication, c.err}
		}
		return unsupported("not a XAdES signature")
	}
	stamped := len(c.passed(SignatureTimestamp)) > 0
	if level == LevelT {
		// Without trust anchors a time-stamp that is there cannot be judged;
		// one more does no harm to the signature.
		if stamped {
			return nil
		}
		return a.stamp(SignatureTimestamp, level)
	}
	if !stamped {
		if err := a.stamp(SignatureTimestamp, level); err != nil {
			return err
		}
	}
	if err := a.addValidationData(); err != nil {
		return err
	}
	if level == LevelLTA {
		if c = a.examine(); a.opts.Renew || len(c.passed(ArchiveTimestamp)) == 0 {
			if err := a.stamp(ArchiveTimestamp, level); err != nil {
				return err
			}
			if err := a.addValidationData(); err != nil {
				return err
			}
		}
	}
	if c = a.examine(); c.out.Level < level {
		return ErrValidationData
	}
	return nil
}

// unsignedProperties returns the UnsignedSignatureProperties of the signature,
// making the element when there is none.
func (a *augmenter) unsignedProperties() (xmldsig.Element, error) {
	var none xmldsig.Element
	for made := false; ; made = true {
		p, err := readProperties(a.doc.Signatures()[a.index])
		if err != nil {
			return none, err
		}
		if !p.unsigned.IsZero() {
			return p.unsigned, nil
		}
		if made || p.qualifying.IsZero() || p.hasOther {
			return none, unsupported("the signature has no place for unsigned properties")
		}
		if err := a.insert(p.qualifying, []byte(`<xades:UnsignedProperties xmlns:xades="`+nsXAdES+
			`"><xades:UnsignedSignatureProperties></xades:UnsignedSignatureProperties></xades:UnsignedProperties>`)); err != nil {
			return none, err
		}
	}
}

func (a *augmenter) insert(parent xmldsig.Element, fragment []byte) error {
	d, err := a.doc.Insert(parent, fragment)
	if err != nil {
		return err
	}
	a.doc = d
	return nil
}

// stamp obtains a time-stamp, checks it and adds it.
func (a *augmenter) stamp(kind TimestampKind, level Level) error {
	if a.opts.Timestamper == nil {
		return ErrValidationData
	}
	if _, err := a.unsignedProperties(); err != nil {
		return err
	}
	c := a.examine()
	input, err := c.imprintInput(kind, a.opts.CanonicalizationMethod, len(c.props.unsigned.Children()))
	if err != nil {
		return err
	}
	hash := a.opts.TimestampHash
	if digestURI(hash) == "" || !hash.Available() {
		return unsupported("time-stamp hash")
	}
	h := hash.New()
	h.Write(input)
	der, err := a.opts.Timestamper.Timestamp(a.ctx, hash, h.Sum(nil))
	if err != nil {
		return err
	}
	// The authority's clock is read now, after it answered.
	c = a.examine()
	t, err := c.val.token(der, func() ([]byte, error) { return input, nil }, c.opts.Time)
	if err != nil {
		return err
	}
	if len(c.opts.Roots) > 0 || c.opts.TrustedLists != nil {
		p := c.val.path(t.signer, pathQuery{at: c.opts.Time, purpose: forTimestamping})
		switch {
		case p.status != ChainTrusted || p.revocation == RevocationRevoked:
			return p.err
		case level > LevelT && p.revocation != RevocationGood:
			return ErrValidationData
		}
	}

	id, err := randomID()
	if err != nil {
		return err
	}
	prefix, namespace, name := "xades", nsXAdES, "xades:SignatureTimeStamp"
	if kind == ArchiveTimestamp {
		prefix, namespace, name = "xades141", nsXAdES141, "xades141:ArchiveTimeStamp"
	}
	w := &xmlWriter{}
	w.open(name, "xmlns:"+prefix, namespace, "Id", id)
	w.open("ds:CanonicalizationMethod", "xmlns:ds", xmldsig.Namespace, "Algorithm", a.opts.CanonicalizationMethod)
	w.close("ds:CanonicalizationMethod")
	w.binary("xades:EncapsulatedTimeStamp", der, "xmlns:xades", nsXAdES)
	w.close(name)
	unsigned, err := a.unsignedProperties()
	if err != nil {
		return err
	}
	return a.insert(unsigned, w.b)
}

// addValidationData puts into the signature what is missing to verify its
// certificate and those of its time-stamps from the trust anchors alone (EN
// 319 132-1 sections 5.4 and 5.5.1).
func (a *augmenter) addValidationData() error {
	c := a.examine()
	var certs, stampCerts []*certificate
	var crls, stampCRLs []*crlItem
	var ocsps, stampOCSPs []*ocspItem
	judge := func(leaf *certificate, q pathQuery) (pathResult, error) {
		p := c.val.path(leaf, q)
		switch {
		case p.status != ChainTrusted || p.revocation == RevocationRevoked:
			return p, &VerifyError{a.index, Indeterminate, p.sub, p.err}
		case p.revocation != RevocationGood:
			return p, ErrValidationData
		}
		return p, nil
	}
	if c.signer == nil || len(c.passed(SignatureTimestamp)) == 0 {
		return ErrValidationData
	}
	p, err := judge(c.signer, pathQuery{at: c.out.BestSignatureTime, purpose: forSigning})
	if err != nil {
		return err
	}
	certs, crls, ocsps = slices.Concat(p.chain, p.signers), p.crls, p.ocsps
	for _, s := range c.stamps {
		if s.result.Status != Passed {
			continue
		}
		p, err := judge(s.token.signer, pathQuery{at: s.token.time, purpose: forTimestamping})
		if err != nil {
			return err
		}
		stampCerts = append(append(stampCerts, p.chain...), p.signers...)
		stampCRLs = append(stampCRLs, p.crls...)
		stampOCSPs = append(stampOCSPs, p.ocsps...)
	}

	unsigned, err := a.unsignedProperties()
	if err != nil {
		return err
	}
	// What the signature holds already is not repeated.
	held := &examination{sig: a.doc.Signatures()[a.index], opts: &VerifyOptions{}, ev: &evidence{}}
	if held.props, err = readProperties(held.sig); err != nil {
		return err
	}
	if err := held.collect(); err != nil {
		return err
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
	fresh := func(key string) bool {
		if seen[key] {
			return false
		}
		seen[key] = true
		return true
	}
	certificates := func(list []*certificate) (out [][]byte) {
		for _, x := range list {
			if fresh("c" + string(x.raw)) {
				out = append(out, x.raw)
			}
		}
		return out
	}
	lists := func(list []*crlItem) (out [][]byte) {
		for _, x := range list {
			if fresh("r" + string(x.raw)) {
				out = append(out, x.raw)
			}
		}
		return out
	}
	responses := func(list []*ocspItem) (out [][]byte) {
		for _, x := range list {
			if fresh("o" + string(x.raw)) {
				out = append(out, x.raw)
			}
		}
		return out
	}

	w := &xmlWriter{}
	values := func(certs [][]byte, attrs ...string) {
		w.open("xades:CertificateValues", attrs...)
		for _, x := range certs {
			w.binary("xades:EncapsulatedX509Certificate", x)
		}
		w.close("xades:CertificateValues")
	}
	revocation := func(crls, ocsps [][]byte, attrs ...string) {
		w.open("xades:RevocationValues", attrs...)
		if len(crls) > 0 {
			w.open("xades:CRLValues")
			for _, x := range crls {
				w.binary("xades:EncapsulatedCRLValue", x)
			}
			w.close("xades:CRLValues")
		}
		if len(ocsps) > 0 {
			w.open("xades:OCSPValues")
			for _, x := range ocsps {
				w.binary("xades:EncapsulatedOCSPValue", x)
			}
			w.close("xades:OCSPValues")
		}
		w.close("xades:RevocationValues")
	}
	has := func(local string) bool { return len(childrenNamed(unsigned, nsXAdES, local)) > 0 }
	if !has("CertificateValues") {
		values(certificates(certs), "xmlns:xades", nsXAdES)
		certs = nil
	}
	if !has("RevocationValues") {
		if r, o := lists(crls), responses(ocsps); len(r)+len(o) > 0 {
			revocation(r, o, "xmlns:xades", nsXAdES)
		}
		crls, ocsps = nil, nil
	}
	moreCerts := certificates(slices.Concat(certs, stampCerts))
	moreCRLs := lists(slices.Concat(crls, stampCRLs))
	moreOCSPs := responses(slices.Concat(ocsps, stampOCSPs))
	if len(moreCerts)+len(moreCRLs)+len(moreOCSPs) > 0 {
		w.open("xades141:TimeStampValidationData", "xmlns:xades141", nsXAdES141, "xmlns:xades", nsXAdES)
		if len(moreCerts) > 0 {
			values(moreCerts)
		}
		if len(moreCRLs)+len(moreOCSPs) > 0 {
			revocation(moreCRLs, moreOCSPs)
		}
		w.close("xades141:TimeStampValidationData")
	}
	if len(w.b) == 0 {
		return nil
	}
	return a.insert(unsigned, w.b)
}
