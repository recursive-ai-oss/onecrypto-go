package ades

// PAdES (ETSI EN 319 142-1) as far as it concerns the octets: what a PDF
// signature dictionary and document security store hold. Reading and writing
// PDF files is left to the caller.

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// Adobe's attribute for revocation data inside the signed attributes.
var oidRevocationInfoArchival = asn1.ObjectIdentifier{1, 2, 840, 113583, 1, 1, 8}

// The SubFilter values of PDF signatures this package judges.
const (
	SubFilterCAdES             = "ETSI.CAdES.detached"
	SubFilterPKCS7             = "adbe.pkcs7.detached"
	SubFilterDocumentTimestamp = "ETSI.RFC3161"
)

// PDFSignature is one signature of a PDF file, as whatever reads the file
// gives it.
//
// The reader of the file must see to it that SignedContent is what the
// ByteRange selects, that the range starts at the beginning of the file and
// leaves out the Contents string and nothing else, and it must tell the user
// about anything in the file beyond the last revision a signature covers: none
// of that can be checked here.
type PDFSignature struct {
	// Field is the name of the signature field.
	Field     string
	SubFilter string
	// Contents is the decoded Contents string, its zero padding included or
	// not.
	Contents []byte
	// SignedContent is the octets ByteRange selects, in order. It is read
	// once.
	SignedContent io.Reader
	// RevisionEnd is the offset in the file at which the revision ByteRange
	// covers ends.
	RevisionEnd int64
	// SigningTime is the M entry of the dictionary, the signer's own claim,
	// zero when absent.
	SigningTime time.Time
}

// PDFStore is the validation data of a document security store (EN 319 142-1
// section 5.4): DER certificates, certificate lists and OCSPResponses. Nothing
// vouches for it.
type PDFStore struct {
	Certificates  [][]byte
	CRLs          [][]byte
	OCSPResponses [][]byte
}

// PAdESSignature is what was found out about one signature or document
// time-stamp of a PDF file.
type PAdESSignature struct {
	Outcome
	Field     string
	SubFilter string
	// DocumentTimestamp is set for a document time-stamp, whose Outcome says
	// whether it holds; its time is in BestSignatureTime and Timestamps.
	DocumentTimestamp bool
	// Signer is the SignerInfo of a signature, nil for a document time-stamp
	// and for a signature that cannot be read.
	Signer *cms.SignerInfo
	// Findings are remarks that do not change the outcome.
	Findings []PAdESFinding
}

// PAdESFinding is a remark on one signature of a PDF file.
type PAdESFinding string

// FindingRevocationArchivalNotRead: the signature has the signed attribute
// adbe-revocationInfoArchival, whose revocation data this package does not
// read. A revocation recorded only there goes unnoticed.
const FindingRevocationArchivalNotRead PAdESFinding = "revocation-info-archival-not-read"

// PAdESResult is the outcome of verifying the signatures of a PDF file.
type PAdESResult struct {
	// Signatures has one entry for each given, in the same order.
	Signatures []*PAdESSignature

	exams []*examination
}

// Report returns the outcome as an ETSI TS 119 102-2 validation report; see
// [XAdESResult.Report].
func (r *PAdESResult) Report() ([]byte, error) {
	var all []*Outcome
	if r != nil {
		for _, s := range r.Signatures {
			all = append(all, &s.Outcome)
		}
	}
	return report(all)
}

// ValidationData returns what a document security store needs so that every
// signature and document time-stamp can be verified from the trust anchors
// alone (level B-LT). Every signature must have passed and every certificate
// below an anchor needs revocation data, from the options or the file.
func (r *PAdESResult) ValidationData() (PDFStore, error) {
	var out PDFStore
	if r == nil || len(r.exams) == 0 {
		return out, ErrNoSignatures
	}
	seen := map[string]bool{}
	add := func(to *[][]byte, raw []byte) {
		if !seen[string(raw)] {
			seen[string(raw)] = true
			*to = append(*to, raw)
		}
	}
	for i, c := range r.exams {
		if e := r.Signatures[i].Err; e != nil {
			return PDFStore{}, e
		}
		// A budget of this call: a result may be read from several goroutines.
		opts, exam := *c.opts, *c
		opts.budget = validate.NewBudget(0, 0)
		exam.opts, exam.val = &opts, newValidator(&opts, c.ev)
		m, err := exam.validationData(i)
		if err != nil {
			return PDFStore{}, err
		}
		for _, x := range slices.Concat(m.certs, m.stampCerts) {
			add(&out.Certificates, x.raw)
		}
		for _, x := range slices.Concat(m.crls, m.stampCRLs) {
			add(&out.CRLs, x.raw)
		}
		for _, x := range slices.Concat(m.ocsps, m.stampOCSPs) {
			add(&out.OCSPResponses, x.raw)
		}
	}
	return out, nil
}

// pdfEntry is one signature as read.
type pdfEntry struct {
	in PDFSignature
	// message is Contents without its padding.
	message []byte
	sd      *cms.SignedData
	err     error

	// For a document time-stamp: the digest of its content, and the entries
	// whose Contents that content holds.
	hash   crypto.Hash
	digest []byte
	covers map[int]bool
}

// trimContents returns the encoding Contents starts with, which only zeros may
// follow.
func trimContents(contents []byte) ([]byte, error) {
	v, rest, err := der.Parse(contents)
	if err != nil {
		return nil, err
	}
	for _, b := range rest {
		if b != 0 {
			return nil, formatError("something follows the signature in Contents")
		}
	}
	return v.Raw, nil
}

// VerifyPAdES verifies the signatures and document time-stamps of a PDF file.
// A signature that carries content of its own is refused, even when that
// content is the octets the file signs.
//
// A document time-stamp is proof that a signature existed only when its
// revision is the later one and its content holds the Contents of that
// signature, in hexadecimal, as a PDF file writes it.
//
// The error is nil only when there is at least one signature and each entry is
// TotalPassed. The result is returned with the error: with [ErrNoSignatures]
// when the entries are document time-stamps alone, which sign nothing, whatever
// their own outcomes say; it then also matches the error of a time-stamp that
// failed.
func VerifyPAdES(signatures []PDFSignature, store PDFStore, opts *VerifyOptions) (*PAdESResult, error) {
	o := opts.clone()
	given, err := callerEvidence(&o)
	if err != nil {
		return nil, err
	}
	if len(signatures) == 0 {
		return nil, ErrNoSignatures
	}
	max := o.Limits.MaxSignatures
	if max <= 0 {
		max = 64
	}
	if len(signatures) > max {
		return nil, limited("signature count")
	}
	entries := make([]*pdfEntry, len(signatures))
	for i, in := range signatures {
		e := &pdfEntry{in: in}
		entries[i] = e
		if e.message, e.err = trimContents(in.Contents); e.err != nil {
			continue
		}
		e.sd, e.err = cms.ParseSignedData(e.message, o.Policy.Limits)
		if in.SubFilter == SubFilterDocumentTimestamp && e.err == nil {
			e.hash, e.err = tokenHash(e.sd)
		}
	}
	for i, e := range entries {
		if e.in.SubFilter == SubFilterDocumentTimestamp && e.err == nil {
			if err := readTimestamped(entries, i); err != nil {
				return nil, err
			}
		}
	}

	base := given.clone()
	note := func(err error) {
		if err != nil {
			base.note(err)
		}
	}
	for _, c := range store.Certificates {
		_, err := base.addCertificate(c, true)
		note(err)
	}
	for _, c := range store.CRLs {
		note(base.addCRL(c, true))
	}
	for _, c := range store.OCSPResponses {
		note(base.addOCSP(c, true))
	}

	d := &pdfDocument{entries: entries, opts: &o, given: given, base: base, budget: newBudget(&o)}
	res := &PAdESResult{}
	var failure error
	for i, e := range entries {
		result := &PAdESSignature{Field: e.in.Field, SubFilter: e.in.SubFilter, DocumentTimestamp: e.in.SubFilter == SubFilterDocumentTimestamp}
		var c *examination
		if result.DocumentTimestamp {
			c, err = d.examineTimestamp(i, result)
		} else {
			c, err = d.examineSignature(i, result)
		}
		if err != nil {
			return nil, err
		}
		c.finish()
		failure = first(failure, c.verdict(i))
		res.Signatures = append(res.Signatures, result)
		res.exams = append(res.exams, c)
	}
	if !slices.ContainsFunc(res.Signatures, func(s *PAdESSignature) bool { return !s.DocumentTimestamp }) {
		// A time-stamp that failed still says so to errors.Is.
		return res, noSignatures(failure)
	}
	return res, failure
}

// readTimestamped reads the content of the document time-stamp at index i once:
// it takes its digest and finds which earlier signatures it holds.
func readTimestamped(entries []*pdfEntry, i int) error {
	e := entries[i]
	e.covers = map[int]bool{}
	if e.in.SignedContent == nil {
		return formatError("a signature without signed content")
	}
	needles := map[int][]byte{}
	overlap := 0
	for j, other := range entries {
		if j != i && other.message != nil && other.in.RevisionEnd < e.in.RevisionEnd {
			needles[j] = []byte(hex.EncodeToString(other.message))
			overlap = max(overlap, len(needles[j]))
		}
	}
	h := e.hash.New()
	var window []byte
	chunk := make([]byte, max(64<<10, overlap))
	for {
		n, err := io.ReadFull(e.in.SignedContent, chunk)
		h.Write(chunk[:n])
		if len(needles) > 0 {
			keep := min(len(window), max(overlap-1, 0))
			window = append(window[:0], window[len(window)-keep:]...)
			window = append(window, bytes.ToLower(chunk[:n])...)
			for j, needle := range needles {
				if bytes.Contains(window, needle) {
					e.covers[j] = true
					delete(needles, j)
				}
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return err
		}
	}
	e.digest = h.Sum(nil)
	return nil
}

type pdfDocument struct {
	entries []*pdfEntry
	opts    *VerifyOptions
	// given is the evidence of the caller, and base it with that of the
	// store.
	given, base *evidence
	// stamps and budget are shared by everything in the file.
	stamps int
	budget *xmldsig.Budget
}

// documentStamp describes the document time-stamp at index j.
func (d *pdfDocument) documentStamp(j int) *stamp {
	e := d.entries[j]
	s := cmsStamp(DocumentTimestamp, e.message, func(h crypto.Hash) ([]byte, error) {
		if h != e.hash {
			return nil, formatError("the time-stamp changed its hash function")
		}
		return e.digest, nil
	})
	s.position, s.rank = j, len(e.covers)
	// It is over the whole of what it holds: the signature with its own
	// time-stamps, and earlier document time-stamps.
	s.covers = func(o *stamp) bool { return o.kind != DocumentTimestamp || e.covers[o.position] }
	return s
}

// addDocumentStamps adds to c the document time-stamps over entry i.
func (d *pdfDocument) addDocumentStamps(c *examination, i int) error {
	for j, e := range d.entries {
		if e.covers[i] {
			if d.stamps++; d.stamps > maxDocumentStamps {
				return limited("time-stamp count")
			}
			c.stamps = append(c.stamps, d.documentStamp(j))
		}
	}
	return nil
}

func (d *pdfDocument) examineTimestamp(i int, result *PAdESSignature) (*examination, error) {
	e := d.entries[i]
	c := newExamination(d.opts, d.base, &result.Outcome)
	c.documentStamp = true
	c.out.SigningTime = e.in.SigningTime
	if e.err != nil {
		c.fail(TotalFailed, FormatFailure, e.err)
		return c, nil
	}
	own := d.documentStamp(i)
	c.stamps = []*stamp{own}
	if err := d.addDocumentStamps(c, i); err != nil {
		return nil, err
	}
	c.timestamps()
	if own.result.Status == NotChecked {
		// The process asked for does not use time-stamps; this one is what
		// is being verified.
		if err := c.readStamp(own, c.proofFor(own)); err != nil {
			own.result.Status, own.result.Err = Failed, err
		} else {
			own.result.Status = Passed
		}
	}
	c.out.Timestamps = []*Timestamp{own.result}
	c.out.Certificate = own.result.Certificate
	if err := own.result.Err; err != nil {
		switch {
		case errors.Is(err, errs.ErrTampered):
			c.fail(TotalFailed, HashFailure, err)
		case errors.Is(err, errs.ErrFormat):
			c.fail(TotalFailed, FormatFailure, err)
		default:
			c.fail(Indeterminate, NoCertificateChainFound, err)
		}
		return c, nil
	}
	c.signer = own.token.signer
	c.out.PKIXCertificate = c.signer.full
	c.out.Integrity, c.out.SigningCertificate = Passed, Passed
	c.out.BestSignatureTime = own.token.time
	p := c.val.path(c.signer, pathQuery{at: c.proofFor(own), purpose: forTimestamping})
	c.out.Chain, c.out.Revocation = p.status, p.revocation
	switch {
	case p.status == ChainTrusted && p.revocation == RevocationUnknown && !c.accepts(p):
		c.out.Chain = ChainRevocationUnknown
	case p.status == ChainTrusted:
		if p.x509Chain != nil {
			c.out.Chains = append(c.out.Chains, p.x509Chain)
		}
		c.out.PKIXChain = p.pkixChain()
	}
	return c, nil
}

func (d *pdfDocument) examineSignature(i int, result *PAdESSignature) (*examination, error) {
	e := d.entries[i]
	fail := func(ind Indication, err error) *examination {
		c := newExamination(d.opts, d.base, &result.Outcome)
		c.fail(ind, FormatFailure, err)
		return c
	}
	switch {
	case e.err != nil:
		return fail(TotalFailed, e.err), nil
	case e.in.SubFilter != SubFilterCAdES && e.in.SubFilter != SubFilterPKCS7:
		return fail(Indeterminate, unsupported("a signature of this SubFilter")), nil
	// EN 319 142-1 section 4.1: one signer, over content that is outside.
	case !e.sd.Detached || len(e.sd.Signers) != 1:
		return fail(TotalFailed, formatError("Contents is not a detached signature with one signer")), nil
	case e.in.SignedContent == nil:
		return nil, formatError("a signature without signed content")
	}
	doc := &cadesDocument{data: e.message, sd: e.sd, budget: d.budget, stamps: d.stamps}
	if err := doc.verifyIntegrity(e.in.SignedContent, d.opts, d.base); err != nil {
		return nil, err
	}
	si := e.sd.Signers[0]
	inner := &CAdESSignature{}
	c := &cadesExam{examination: newExamination(d.opts, d.base, &result.Outcome), doc: doc, si: si, result: inner}
	c.documentStampsMakeT = true
	c.out.value = si.Signature
	result.Signer = si
	if _, ok := si.SignedAttribute(oidRevocationInfoArchival); ok {
		result.Findings = append(result.Findings, FindingRevocationArchivalNotRead)
	}
	collectCMS(c.ev, e.sd)
	c.collectValues()
	if err := c.collectStamps(); err != nil {
		return nil, err
	}
	d.stamps = doc.stamps
	// The stamps of the signature itself cover no document time-stamp.
	if err := d.addDocumentStamps(c.examination, i); err != nil {
		return nil, err
	}
	c.run(&pdfClaims{time: e.in.SigningTime, subFilter: e.in.SubFilter})
	return c.examination, nil
}

// pdfClaims is what a PDF signature dictionary says beside the message.
type pdfClaims struct {
	time      time.Time
	subFilter string
}

// SignPAdES makes the Contents of a PDF signature of SubFilter
// [SubFilterCAdES] over content, the octets ByteRange selects, at level B-B or
// B-T. It writes no signing-time attribute: the time goes in the M entry. opts
// is as for [SignCAdES]; Detached, SigningTime, ContentType and
// ValidationAttributes are not used. Higher levels add a document security
// store, see [PAdESResult.ValidationData], and a document time-stamp.
func SignPAdES(ctx context.Context, content io.Reader, signer cms.Signer, opts *CAdESOptions) ([]byte, error) {
	o, signers, so, err := pdfOptions(signer, opts)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := cms.Sign(&out, content, signers, so); err != nil {
		return nil, err
	}
	// cms.Sign streams, and so writes BER.
	message, err := der.Options{}.FromBER(out.Bytes())
	if err != nil {
		return nil, err
	}
	if o.Level <= LevelB {
		return message, nil
	}
	return TimestampPAdES(ctx, message, &o)
}

// PreparePAdES is [SignPAdES] in two phases, up to the signature value. Sign
// what [cms.Prepared.ToBeSigned] says, complete it, and reach level B-T with
// [TimestampPAdES].
func PreparePAdES(content io.Reader, signer cms.Signer, opts *CAdESOptions) (*cms.Prepared, error) {
	o, signers, so, err := pdfOptions(signer, opts)
	if err != nil {
		return nil, err
	}
	if o.Level > LevelB {
		return nil, unsupported("a two-phase signature starts at B-B")
	}
	return cms.Prepare(content, signers, so)
}

func pdfOptions(signer cms.Signer, opts *CAdESOptions) (CAdESOptions, []cms.Signer, *cms.SignOptions, error) {
	var o CAdESOptions
	if opts != nil {
		o = *opts
	}
	switch {
	case o.Level > LevelT:
		return o, nil, nil, unsupported("a PDF signature is made at B-B or B-T and raised in the file")
	case o.Level > LevelB && o.Timestamper == nil:
		return o, nil, nil, ErrValidationData
	}
	o.Detached, o.ContentType = true, nil
	signers, so, err := o.prepareSigner(signer)
	if err != nil {
		return o, nil, nil, err
	}
	so.NoSigningTime, so.SigningTime = true, time.Time{}
	return o, signers, so, nil
}

// TimestampPAdES adds a signature time-stamp to the Contents of a PDF
// signature, which makes it B-T. It does not verify the signature, having no
// content to verify it over: verify the result with [VerifyPAdES]. opts.Timestamper is required. The token is
// checked, and its authority too when opts.Validation has trust anchors.
func TimestampPAdES(ctx context.Context, contents []byte, opts *CAdESOptions) ([]byte, error) {
	var o CAdESOptions
	if opts != nil {
		o = *opts
	}
	if o.Timestamper == nil {
		return nil, ErrValidationData
	}
	hash := cmp.Or(o.TimestampHash, crypto.SHA256)
	if _, err := hashOID(hash); err != nil {
		return nil, err
	}
	message, err := trimContents(contents)
	if err != nil {
		return nil, err
	}
	var v VerifyOptions
	if o.Validation != nil {
		v = *o.Validation
	}
	if v.Policy == nil {
		v.Policy = o.Policy
	}
	verify := v.clone()
	sd, err := cms.ParseSignedData(message, verify.Policy.Limits)
	if err != nil {
		return nil, err
	}
	if len(sd.Signers) != 1 {
		return nil, formatError("Contents is not a signature with one signer")
	}
	value := sd.Signers[0].Signature
	token, err := o.Timestamper.Timestamp(ctx, hash, digest(hash, value))
	if err != nil {
		return nil, err
	}
	// The authority's clock is read now, after it answered.
	verify = v.clone()
	given, err := callerEvidence(&verify)
	if err != nil {
		return nil, err
	}
	c := newExamination(&verify, given, &Outcome{})
	t, err := c.val.token(token, stampedOctets(func() ([]byte, error) { return value, nil }), verify.Time)
	if err != nil {
		return nil, err
	}
	if verify.hasRoots() || verify.TrustedLists != nil {
		if p := c.val.path(t.signer, pathQuery{at: verify.Time, purpose: forTimestamping}); p.status != ChainTrusted || p.revocation == RevocationRevoked {
			return nil, p.err
		}
	}
	return cms.Augment(message, cms.Additions{UnsignedAttributes: []cms.Attribute{{Type: oidSignatureTimestamp, Values: [][]byte{token}}}}, verify.Policy.Limits)
}
