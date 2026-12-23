package pdf

// The comparison of later revisions that onepdf makes, which stands beside the
// one in changes.go: a change is accepted only when both accept it. It reads
// what that comparison does not: bytes and cross-reference data that readers
// take differently, and what a page draws. Of onepdf's verdicts only the
// coverage and the changes are used; signatures and trust are judged by
// package ades.

import (
	"crypto/x509"
	"fmt"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onepdf/sign"
)

// accepted returns the certificates that onepdf may trust a later signature
// by: the caller's anchors, and those of the signatures and time-stamps that
// package ades accepted, which covers trust that does not come as a root.
func accepted(o *ades.VerifyOptions, inner *ades.PAdESResult) []*x509.Certificate {
	var out []*x509.Certificate
	add := func(c *x509.Certificate) {
		if c != nil {
			out = append(out, c)
		}
	}
	if o.TrustedLists == nil {
		for _, c := range o.Roots {
			add(c)
		}
	}
	for _, s := range inner.Signatures {
		// A missing revocation status is reported by this package as such,
		// not as a change that is forbidden.
		if s.Indication != ades.TotalPassed && !unchecked(s.Err) {
			continue
		}
		add(s.Certificate)
		for _, t := range s.Timestamps {
			if t.Status == ades.Passed {
				add(t.Certificate)
			}
		}
	}
	return out
}

// compare has onepdf compare the revisions that follow each signature. One
// call covers all signatures, so that they share its limit on work. The file
// is opened again, so that neither comparison sees what the other one read.
func (r *reader) compare(o *VerifyOptions, inner *ades.PAdESResult) (*sign.Report, error) {
	doc, err := r.open(r.file, false)
	if err != nil {
		return nil, err
	}
	options := []sign.VerifyOption{
		sign.WithTrustAnchors(accepted(&o.VerifyOptions, inner)...),
		sign.WithExtraCertificates(slices.DeleteFunc(slices.Clone(o.Certificates), func(c *x509.Certificate) bool { return c == nil })...),
		sign.WithKeyUsageRequired(false),
		sign.WithChangeAnalysis(!o.SkipChangeAnalysis),
	}
	if o.AllowUncheckedVisibleContent {
		options = append(options, sign.WithUncheckedContentAllowed())
	}
	if at := o.Time; !at.IsZero() {
		options = append(options, sign.WithClock(func() time.Time { return at }))
	}
	report, err := sign.VerifyContext(r.ctx, doc, options...)
	if e := r.ctx.Err(); e != nil {
		return nil, e
	}
	return report, fromPDF(err)
}

// judgeLater applies onepdf's comparison to the signature of field f. Anything
// but a plain acceptance is a refusal.
func (r *reader) judgeLater(s *Signature, i int, f *SignatureField, report *sign.Report) {
	refuse := func(why string) {
		s.fail(i, ades.Indeterminate, ades.SigConstraintsFailure, fmt.Errorf("%w: %s", ErrModified, why))
	}
	found := false
	for _, v := range report.Signatures {
		if v.Signature.FieldName() != f.Name || !slices.Equal(v.Signature.ByteRange(), f.ByteRange[:]) {
			continue
		}
		found = true
		// What the comparison of this package says of each object.
		own, forbidden := map[int][]int{}, map[int]bool{}
		for i, c := range s.Changes {
			own[c.Object] = append(own[c.Object], i)
			if !c.Allowed && !c.Unchecked {
				forbidden[c.Object] = true
			}
		}
		why, listed, added := "", 0, 0
		for _, c := range v.Changes {
			if c.Allowed && !c.Unchecked {
				continue
			}
			if !r.step() {
				return
			}
			// What cannot be checked is marked so on what is listed already,
			// except where this package refuses the object outright.
			marked := false
			if c.Unchecked && c.Object != 0 && !forbidden[c.Object] {
				for _, i := range own[c.Object] {
					x := &s.Changes[i]
					x.Visible, x.Unchecked, x.Allowed, marked = true, true, x.Allowed && c.Allowed, true
				}
			}
			change := Change{
				Object: c.Object, Kind: kindOf(c.Category), Allowed: c.Allowed, Visible: c.Unchecked,
				Unchecked: c.Unchecked && !forbidden[c.Object], Description: c.Description,
			}
			if c.Allowed {
				// Accepted on request, and so it has to be listed.
				if !marked && !forbidden[c.Object] {
					if added == maxChanges {
						why, listed = "there are more changes than can be listed", listed+1
						break
					}
					added++
					s.Changes = append(s.Changes, change)
				}
				continue
			}
			if why == "" {
				why = c.Description
			}
			if listed == maxChanges {
				break
			}
			listed++
			s.Changes = append(s.Changes, change)
		}
		covered := v.Coverage == sign.CoverageWholeDocument || v.Coverage == sign.CoverageAllowedChanges
		if covered && listed == 0 {
			continue
		}
		if listed > 0 || v.Coverage == sign.CoverageDisallowedChanges || v.Coverage == sign.CoverageUncheckedContent {
			s.DisallowedChanges = true
		}
		if why == "" {
			why = "what follows the signed bytes could not be judged"
			if n := len(v.Warnings); n > 0 {
				why = v.Warnings[n-1]
			}
		}
		refuse(why)
	}
	if !found {
		refuse("what follows the signed bytes was not compared")
	}
}

func kindOf(c sign.ChangeCategory) ChangeKind {
	switch c {
	case sign.ChangeFormFieldValue:
		return ChangeForm
	case sign.ChangeNewSignature:
		return ChangeSignature
	case sign.ChangeAnnotation:
		return ChangeAnnotation
	case sign.ChangePageContent:
		return ChangeContent
	case sign.ChangeValidationData:
		return ChangeValidationData
	}
	return ChangeOther
}
