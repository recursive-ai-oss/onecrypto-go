package ades

// Verifying containers (EN 319 162-1, with EN 319 102-1 for each signature).

import (
	"bytes"
	"crypto"
	"crypto/subtle"
	"errors"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// ASiCSignature is what was found out about one signature or time-stamp file.
type ASiCSignature struct {
	File string
	Kind ASiCEvidenceKind
	// Indication is the worst of the signatures of the file and of the
	// manifest that says what they are over.
	Indication Indication
	// Covered names the data files the file is over, sorted. It is empty
	// unless the signatures, or the token, are sound, which is less than
	// having passed: ASiCResult.Uncovered says what no passed signature covers.
	Covered []string
	// signed names the data files that a signature of the file which passed
	// covers.
	signed []string
	// Level is the level of the first signature of a signature file.
	Level Level
	// CAdES and XAdES hold the signatures of a signature file, and Timestamp
	// the outcome of a token.
	CAdES     []*CAdESSignature
	XAdES     []*XAdESSignature
	Timestamp *Timestamp
	// Err says why Indication is not TotalPassed.
	Err error
}

// ASiCResult is the outcome of verifying a container.
type ASiCResult struct {
	Type ASiCType
	// Indication is TotalPassed only when every signature passed, nothing is
	// wrong with the container and every data file is signed, or the options
	// accept the ones that are not.
	Indication Indication
	Signatures []*ASiCSignature
	// ArchiveTimestamps are those of the archive manifests, the latest first.
	// One that does not pass proves nothing and is otherwise set aside.
	ArchiveTimestamps []*Timestamp
	// Uncovered names the data files that no signature that passed covers,
	// those under a time-stamp alone included. In a container without any
	// signature it names those that no time-stamp covers either.
	Uncovered []string
	// TimestampOnly names the data files that no signature covers but a
	// time-stamp does: nobody has signed them.
	TimestampOnly []string
	Findings      []ASiCFinding
}

// containerWork is what the signatures of one container share.
type containerWork struct {
	opts   VerifyOptions
	given  *evidence
	budget *xmldsig.Budget
	stamps int
	// signatures counts those of all the files.
	signatures int
	a          *ASiC
	res        *ASiCResult
	// files is the entries of a by name.
	files map[string][]byte
	// unsigned is set when there are signature or time-stamp files and none
	// of them is a signature.
	unsigned bool
	// proven is the time each entry is proven to have existed at by an
	// archive time-stamp.
	proven map[string]time.Time
	// archiveTokens are the tokens of archive manifests, which are not
	// evidence of their own.
	archiveTokens map[string]bool
}

func (w *containerWork) find(f ASiCFinding) {
	if !slices.Contains(w.res.Findings, f) {
		w.res.Findings = append(w.res.Findings, f)
	}
}

func (w *containerWork) file(name string) ([]byte, bool) {
	data, ok := w.files[name]
	return data, ok
}

// VerifyASiC verifies the signatures and time-stamps of a container and what
// they cover. opts.Container bounds what is read.
//
// The error is nil only when the result is TotalPassed. With the default
// options that means every data file is covered by a signature that passed: a
// time-stamp alone does not make a file signed, a signature that did not pass
// covers nothing, and a signature that covers no data file fails the container. VerifyOptions.AllowUncoveredFiles and
// AllowTimestampOnlyFiles relax this; the result still names the files
// concerned, in Uncovered and TimestampOnly, and a container without any
// signature has [FindingNoSignature].
//
// A container whose time-stamps have no signature beside them is not
// TotalPassed either: the result is returned with an error matching
// [ErrNoSignatures], whatever the outcomes of the time-stamps, unless
// VerifyOptions.AllowTimestampOnlyFiles is set. A file that cannot be read as
// a container is an error without a result, as for [ReadASiC].
//
// A CAdES signature or time-stamp is checked over the files of the container:
// a signature file that carries content of its own is refused, even when that
// content is a data file's.
//
// A XAdES signature covers a data file that it references as it is or through
// canonicalization alone. In the latter case what canonicalization drops, such
// as the XML declaration, comments where the method leaves them out, and with
// the exclusive method namespace declarations that no name uses, can be changed
// without the signature noticing.
func VerifyASiC(data []byte, opts *VerifyOptions) (*ASiCResult, error) {
	o := opts.clone()
	given, err := callerEvidence(&o)
	if err != nil {
		return nil, err
	}
	a, err := ReadASiC(data, o.Container)
	if err != nil {
		return nil, err
	}
	w := &containerWork{opts: o, given: given, budget: newBudget(&o), a: a, files: a.index(), proven: map[string]time.Time{}, archiveTokens: map[string]bool{},
		res: &ASiCResult{Type: a.Type, Findings: slices.Clone(a.Findings)}}
	evidenceFiles := a.Evidence()
	max := o.Limits.MaxSignatures
	if max <= 0 {
		max = 64
	}
	if len(evidenceFiles) > max {
		return nil, limited("signature count")
	}
	if err := w.archives(); err != nil {
		return nil, err
	}
	manifests, err := w.manifests()
	if err != nil {
		return nil, err
	}
	// An archive manifest adds proof to a time-stamp. It does not take the
	// place of judging one that is itself over a manifest or, in ASiC-S, over
	// the data file (EN 319 162-1 sections 4.3 and 4.4, annex A.7).
	evidenceFiles = slices.DeleteFunc(evidenceFiles, func(e ASiCEvidence) bool {
		return w.archiveTokens[e.File] && manifests[e.File] == nil && !(a.Type == ASiCSimple && e.File == metaInf+"timestamp.tst")
	})
	// With no data file, "every data file is covered" would say nothing.
	if len(a.DataFiles()) == 0 || a.Type == ASiCSimple && (len(a.DataFiles()) != 1 || len(evidenceFiles) > 1) {
		w.find(FindingStructure)
	}
	for _, e := range evidenceFiles {
		if err := w.evidence(e, manifests); err != nil {
			return nil, err
		}
	}
	w.coverage(evidenceFiles)
	return w.res, w.verdict()
}

// coverage lists the data files that are not covered and those under
// time-stamps alone. Beside signatures the latter are not covered: a
// time-stamp is not a signature.
func (w *containerWork) coverage(evidenceFiles []ASiCEvidence) {
	signed := slices.ContainsFunc(evidenceFiles, func(e ASiCEvidence) bool {
		return e.Kind == EvidenceCAdES || e.Kind == EvidenceXAdES
	})
	w.unsigned = !signed && len(evidenceFiles) > 0
	if !signed {
		w.find(FindingNoSignature)
	}
	// covered holds true for a file that a passed signature covers, and false
	// for one that only a time-stamp does.
	covered := map[string]bool{}
	for _, s := range w.res.Signatures {
		if s.Kind == EvidenceTimestamp {
			for _, name := range s.Covered {
				covered[name] = covered[name]
			}
		}
		for _, name := range s.signed {
			covered[name] = true
		}
	}
	for _, f := range w.a.DataFiles() {
		switch bySignature, ok := covered[f.Name]; {
		case !ok:
			w.res.Uncovered = append(w.res.Uncovered, f.Name)
		case !bySignature:
			w.res.TimestampOnly = append(w.res.TimestampOnly, f.Name)
			if signed {
				w.res.Uncovered = append(w.res.Uncovered, f.Name)
			}
		}
	}
	slices.Sort(w.res.Uncovered)
	slices.Sort(w.res.TimestampOnly)
	if len(w.res.Uncovered) > 0 {
		w.find(FindingUncovered)
	}
	if len(w.res.TimestampOnly) > 0 {
		w.find(FindingTimestampOnly)
	}
}

// verdict settles the indication of the container.
func (w *containerWork) verdict() error {
	r := w.res
	r.Indication = TotalPassed
	var reason error
	lower := func(i Indication, err error) {
		if r.Indication == TotalPassed || i == TotalFailed && r.Indication != TotalFailed {
			r.Indication, reason = i, err
		} else if i != TotalPassed {
			reason = first(reason, err)
		}
	}
	for _, f := range r.Findings {
		switch f {
		// Files under a time-stamp alone are judged with the uncovered ones
		// beside signatures, and as a container without signatures otherwise.
		case FindingMimeTypeMissing, FindingArchiveChain, FindingTimestampOnly, FindingUncovered:
		case FindingNoSignature:
			// Time-stamps and no signature are judged below, where the
			// caller may accept them.
			if !w.unsigned {
				lower(Indeterminate, ErrNoSignatures)
			}
		case FindingMissingReference, FindingUnsupported:
			lower(Indeterminate, unsupported("container: "+string(f)))
		case FindingDigestMismatch:
			lower(TotalFailed, tampered("container: "+string(f)))
		default:
			lower(TotalFailed, formatError("container: "+string(f)))
		}
	}
	for _, s := range r.Signatures {
		if s.Indication != TotalPassed {
			lower(s.Indication, s.Err)
		}
	}
	// Judged after the signatures, so that why one did not pass is told ahead
	// of the files it therefore leaves uncovered.
	if slices.Contains(r.Findings, FindingUncovered) {
		switch {
		case w.opts.AllowUncoveredFiles:
		case w.unsigned || len(r.Uncovered) > len(r.TimestampOnly):
			lower(Indeterminate, refused("the container holds files that nothing covers"))
		case !w.opts.AllowTimestampOnlyFiles:
			lower(Indeterminate, refused("the container holds files that are time-stamped but not signed"))
		}
	}
	// Stripping the signatures from a time-stamped container leaves this.
	if w.unsigned && !w.opts.AllowTimestampOnlyFiles {
		lower(Indeterminate, ErrNoSignatures)
		if !errors.Is(reason, ErrNoSignatures) {
			// A time-stamp that failed still says so to errors.Is.
			reason = noSignatures(reason)
		}
	}
	if r.Indication == TotalPassed {
		return nil
	}
	return &VerifyError{0, r.Indication, "", reason}
}

// manifests reads the ASiCManifest files, by the signature file each names.
func (w *containerWork) manifests() (map[string]*containerManifest, error) {
	out := map[string]*containerManifest{}
	count := 0
	for _, f := range w.a.Files {
		if !isManifestName(f.Name, "ASiCManifest") {
			continue
		}
		if count++; count > 2*maxTimestamps+128 {
			return nil, limited("manifest count")
		}
		m, err := ParseASiCManifest(f.Data, xmldsig.Limits{})
		if errors.Is(err, errs.ErrLimit) {
			return nil, err
		}
		if err != nil {
			w.find(FindingBadManifest)
			continue
		}
		if _, ok := w.file(m.Signature); !ok {
			w.find(FindingMissingSignature)
			continue
		}
		if out[m.Signature] != nil {
			w.find(FindingBadManifest)
			continue
		}
		out[m.Signature] = &containerManifest{data: f.Data, parsed: m}
	}
	return out, nil
}

type containerManifest struct {
	data   []byte
	parsed *ASiCManifest
}

// check compares the digests of a manifest with the entries, and returns the
// names of those that match.
func (w *containerWork) check(m *ASiCManifest) (matched []string, problem SubIndication, err error) {
	for _, o := range m.Objects {
		data, ok := w.file(o.Name)
		if !ok {
			w.find(FindingMissingReference)
			problem, err = SignedDataNotFound, formatError("a manifest names a file that is not there")
			continue
		}
		hash := digestHash(o.DigestAlgorithm)
		if hash == 0 || !hash.Available() || hash == crypto.SHA1 {
			w.find(FindingBadManifest)
			problem, err = CryptoConstraintsFailure, unsupported("digest algorithm of a manifest reference")
			continue
		}
		if e := w.budget.Charge(int64(len(data))); e != nil {
			return nil, "", limited("digested octets")
		}
		if subtle.ConstantTimeCompare(digest(hash, data), o.Digest) != 1 {
			w.find(FindingDigestMismatch)
			problem, err = HashFailure, tampered("a file does not have the digest its manifest states")
			continue
		}
		matched = append(matched, o.Name)
	}
	return matched, problem, nil
}

// judgeToken checks a time-stamp token over data as evidence proven at proof.
// intact reports that the token is soundly signed and over data.
func (w *containerWork) judgeToken(token, data []byte, proof time.Time) (t *Timestamp, intact bool, err error) {
	if w.stamps++; w.stamps > maxDocumentStamps {
		return nil, false, limited("time-stamp count")
	}
	c := newExamination(&w.opts, w.given, &Outcome{})
	s := cmsStamp(ArchiveTimestamp, token, stampedOctets(func() ([]byte, error) {
		return data, w.budget.Charge(int64(len(data)))
	}))
	if err := c.readStamp(s, proof); err != nil {
		s.result.Status, s.result.Err = Failed, err
	} else {
		s.result.Status = Passed
	}
	return s.result, s.intact, nil
}

// tokenIndication is what a time-stamp that is itself the signature comes to.
func tokenIndication(t *Timestamp) Indication {
	switch {
	case t.Status == Passed:
		return TotalPassed
	case errors.Is(t.Err, errs.ErrTampered), errors.Is(t.Err, errs.ErrFormat):
		return TotalFailed
	}
	return Indeterminate
}

// archives follows the chain of archive manifests from the latest back, each
// proving when what it lists existed (EN 319 162-1 annex A.7). The token of an
// earlier manifest is dated by a later one only if that one lists it: otherwise
// it may have been made, or replaced, afterwards.
func (w *containerWork) archives() error {
	byName := map[string][]byte{}
	for _, f := range w.a.Files {
		if isManifestName(f.Name, "ASiCArchiveManifest") {
			byName[f.Name] = f.Data
		}
	}
	name := latestArchive
	for {
		data, ok := byName[name]
		if !ok {
			break
		}
		delete(byName, name)
		if len(w.res.ArchiveTimestamps) >= maxTimestamps {
			return limited("archive time-stamp count")
		}
		m, err := ParseASiCManifest(data, xmldsig.Limits{})
		if errors.Is(err, errs.ErrLimit) {
			return err
		}
		if err != nil {
			w.find(FindingBadManifest)
			break
		}
		// A signature file named as the token would go unverified.
		if k := evidenceKind(m.Signature); k != 0 && k != EvidenceTimestamp {
			w.find(FindingBadManifest)
			break
		}
		w.archiveTokens[m.Signature] = true
		token, ok := w.file(m.Signature)
		if !ok {
			w.find(FindingMissingSignature)
			break
		}
		matched, problem, err := w.check(m)
		if errors.Is(err, errs.ErrLimit) {
			return err
		}
		proof, ok := w.proven[m.Signature]
		if !ok {
			proof = w.opts.Time
		}
		t, _, e := w.judgeToken(token, data, proof)
		if e != nil {
			return e
		}
		if problem != "" {
			t.Status, t.Err = Failed, err
		}
		w.res.ArchiveTimestamps = append(w.res.ArchiveTimestamps, t)
		if t.Status == Passed && w.opts.Process != ProcessBasic && w.opts.Process != ProcessWithTime {
			for _, n := range matched {
				if old, ok := w.proven[n]; !ok || t.Time.Before(old) {
					w.proven[n] = t.Time
				}
			}
		}
		name = ""
		for _, o := range m.Objects {
			if o.Rootfile && isManifestName(o.Name, "ASiCArchiveManifest") {
				name = o.Name
			}
		}
	}
	if len(byName) > 0 {
		w.find(FindingArchiveChain)
	}
	return nil
}

// evidence verifies one signature or time-stamp file.
func (w *containerWork) evidence(e ASiCEvidence, manifests map[string]*containerManifest) error {
	s := &ASiCSignature{File: e.File, Kind: e.Kind, Indication: TotalPassed}
	w.res.Signatures = append(w.res.Signatures, s)
	lower := func(i Indication, err error) {
		if s.Indication == TotalPassed || i == TotalFailed && s.Indication != TotalFailed {
			s.Indication, s.Err = i, err
		}
	}
	data, _ := w.file(e.File)
	if e.Kind == EvidenceRecord {
		w.find(FindingUnsupported)
		lower(Indeterminate, unsupported("evidence records"))
		return nil
	}
	if e.Kind == EvidenceXAdES {
		return w.xades(s, data, lower)
	}
	// CAdES and time-stamps are over one file: the data file of ASiC-S, or a
	// manifest.
	var content []byte
	var names []string
	m := manifests[e.File]
	switch {
	case m != nil:
		matched, problem, err := w.check(m.parsed)
		if err != nil && problem == "" {
			return err
		}
		if problem != "" {
			i := TotalFailed
			if problem != HashFailure {
				i = Indeterminate
			}
			lower(i, err)
		}
		content = m.data
		names = matched
	case w.a.Type == ASiCSimple && len(w.a.DataFiles()) == 1:
		f := w.a.DataFiles()[0]
		content, names = f.Data, []string{f.Name}
	default:
		w.find(FindingStructure)
		lower(TotalFailed, formatError("nothing says what the file is over"))
		return nil
	}
	sound := false
	if e.Kind == EvidenceTimestamp {
		proof := w.opts.Time
		if t, ok := w.proven[e.File]; ok {
			proof = t
		}
		t, intact, err := w.judgeToken(data, content, proof)
		if err != nil {
			return err
		}
		s.Timestamp = t
		lower(tokenIndication(t), t.Err)
		// Unknown trust does not change what the token is over.
		sound = intact
	} else {
		// Every signature file has its content hashed anew.
		if err := w.budget.Charge(int64(len(content))); err != nil {
			return limited("digested octets")
		}
		o := w.options(e.File)
		d, err := parseCAdES(data, &o)
		if err != nil {
			if errors.Is(err, errs.ErrLimit) {
				return err
			}
			lower(TotalFailed, err)
			return nil
		}
		d.budget, d.stamps = w.budget, w.stamps
		res, err := d.verify(bytes.NewReader(content), &o, w.given)
		if res == nil {
			if errors.Is(err, errs.ErrLimit) {
				return err
			}
			lower(TotalFailed, err)
			return nil
		}
		w.stamps = d.stamps
		if err := w.count(len(res.Signatures)); err != nil {
			return err
		}
		s.CAdES = res.Signatures
		sound = true
		// A manifest may list other things than data files. Without one among
		// them, the signature over it signs no file of the container.
		noData := m != nil && !slices.ContainsFunc(m.parsed.Objects, func(o ASiCObject) bool { return isDataName(o.Name) })
		for i, x := range res.Signatures {
			w.raiseLevel(e.File, &x.Outcome)
			if i == 0 {
				s.Level = x.Level
			}
			if noData && x.Integrity == Passed && x.Indication != TotalFailed {
				w.noDataObject(i, &x.Outcome)
			}
			lower(x.Indication, x.Err)
			if x.Indication == TotalPassed {
				s.signed = slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !isDataName(n) })
				continue
			}
			sound = sound && x.Integrity == Passed && x.Indication != TotalFailed
		}
	}
	if sound {
		for _, n := range names {
			if isDataName(n) {
				s.Covered = append(s.Covered, n)
			}
		}
		slices.Sort(s.Covered)
	}
	return nil
}

// count bounds the signatures of the container as a whole.
func (w *containerWork) count(n int) error {
	max := w.opts.Limits.MaxSignatures
	if max <= 0 {
		max = 64
	}
	if w.signatures += n; w.signatures > max {
		return limited("signature count")
	}
	return nil
}

// options returns the options for the signatures of one file, with what the
// archive time-stamps prove of it.
func (w *containerWork) options(file string) VerifyOptions {
	o := w.opts
	if t, ok := w.proven[file]; ok {
		o.Proofs = append(slices.Clone(o.Proofs), t)
	}
	return o
}

// raiseLevel counts an archive time-stamp of the container towards the level.
func (w *containerWork) raiseLevel(file string, o *Outcome) {
	if _, ok := w.proven[file]; ok && o.Level == LevelLT {
		o.Level = LevelLTA
	}
}

// resolver gives a XAdES signature the entries of the container, and nothing
// else.
func (a *ASiC) resolver() xmldsig.Resolver {
	files := a.index()
	return func(uri string) (xmldsig.External, error) {
		name, err := entryName(uri)
		if err != nil {
			return xmldsig.External{}, err
		}
		data, ok := files[name]
		if !ok || !isDataName(name) {
			return xmldsig.External{}, errs.New(errs.ErrFormat, "ades: no data file of this name in the container")
		}
		return xmldsig.External{Data: bytes.Clone(data)}, nil
	}
}

func (w *containerWork) xades(s *ASiCSignature, data []byte, lower func(Indication, error)) error {
	o := w.options(s.File)
	o.Resolver, o.Transforms = w.a.resolver(), nil
	d, err := xmldsig.Parse(data, o.Limits)
	var res *XAdESResult
	if err == nil {
		res, err = verifyDocument(d, &o, w.given, w.budget)
	}
	if res == nil || len(res.Signatures) == 0 {
		if errors.Is(err, errs.ErrLimit) {
			return err
		}
		lower(TotalFailed, err)
		return nil
	}
	if err := w.count(len(res.Signatures)); err != nil {
		return err
	}
	s.XAdES = res.Signatures
	covered := map[string]bool{}
	for i, x := range res.Signatures {
		w.raiseLevel(s.File, &x.Outcome)
		if i == 0 {
			s.Level = x.Level
		}
		if x.Integrity != Passed || x.Indication == TotalFailed || x.Signature == nil {
			lower(x.Indication, x.Err)
			continue
		}
		files := signedFiles(x.Signature)
		if len(files) == 0 {
			w.noDataObject(i, &x.Outcome)
		}
		lower(x.Indication, x.Err)
		if x.Indication == TotalPassed {
			s.signed = append(s.signed, files...)
		}
		for _, name := range files {
			covered[name] = true
		}
	}
	for name := range covered {
		s.Covered = append(s.Covered, name)
	}
	slices.Sort(s.Covered)
	return nil
}

// noDataObject fails the signature at index i, which signs no data file of the
// container. EN 319 162-1 sections 4.3 and 4.4: the signature of a container is
// over its data files. One over anything else, moved here, is no signature of
// them.
func (w *containerWork) noDataObject(i int, o *Outcome) {
	w.find(FindingNoDataObject)
	o.Indication, o.SubIndication = TotalFailed, FormatFailure
	o.Err = &VerifyError{i, o.Indication, o.SubIndication, formatError("the signature signs no data file of the container")}
	if w.opts.TrustedLists != nil {
		o.Qualification = QualificationNotValid
	}
}

// canonicalizationOnly reports whether the transforms of a reference, if any,
// are all canonicalization methods, which keep the whole of the document.
func canonicalizationOnly(transforms []string) bool {
	for _, t := range transforms {
		switch t {
		case xmldsig.C14N10, xmldsig.C14N10WithComments, xmldsig.C14N11, xmldsig.C14N11WithComments,
			xmldsig.ExclusiveC14N, xmldsig.ExclusiveWithComments:
		default:
			return false
		}
	}
	return true
}

// signedFiles returns the data files a sound signature covers whole.
func signedFiles(s *xmldsig.Signature) []string {
	references := slices.Clone(s.References)
	for _, m := range s.Manifests {
		references = append(references, m.References...)
	}
	var out []string
	for _, r := range references {
		// Another transform could leave part of the file out of the digest.
		if !r.Valid || !r.External || !canonicalizationOnly(r.Transforms) || strings.HasPrefix(r.URI, "#") {
			continue
		}
		if name, err := entryName(r.URI); err == nil && isDataName(name) {
			out = append(out, name)
		}
	}
	return out
}
