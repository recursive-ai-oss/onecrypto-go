package pdf_test

// A revocation status that is missing is reported as that only when nothing
// else is wrong.

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onepdf"
)

func isUnchecked(err error) bool { return errors.Is(err, validate.ErrRevocationUnknown) }

func verifyWith(t *testing.T, file []byte, o pdf.VerifyOptions) (*pdf.Result, error) {
	t.Helper()
	res, err := pdf.Verify(context.Background(), file, &o)
	if res == nil || err == nil {
		t.Fatalf("result %v, error %v", res, err)
	}
	return res, err
}

func TestUncheckedAndModified(t *testing.T) {
	p := newParty(t)
	signed := p.sign(t, plain(), ades.LevelB, nil)
	trust := p.trust
	trust.CRLs = nil
	altered := update(signed, "", map[int]string{4: stream("", "BT /F1 24 Tf 72 720 Td (Pay 999) Tj ET")})
	for _, skip := range []bool{false, true} {
		o := pdf.VerifyOptions{VerifyOptions: trust, SkipChangeAnalysis: skip}
		res, err := verifyWith(t, signed, o)
		if !isUnchecked(err) || !isUnchecked(res.Signatures[0].Err) {
			t.Errorf("skip %v: a sound signature: %v", skip, err)
		}
		res, err = verifyWith(t, altered, o)
		s := res.Signatures[0]
		var reason *ades.VerifyError
		if isUnchecked(err) || isUnchecked(s.Err) || !errors.Is(err, pdf.ErrModified) ||
			s.Indication != ades.Indeterminate || s.SubIndication != ades.SigConstraintsFailure ||
			!errors.As(s.Err, &reason) || reason.SubIndication != ades.SigConstraintsFailure {
			t.Errorf("skip %v: an altered file: %s %s %v", skip, s.Indication, s.SubIndication, err)
		}
	}
}

func TestUncheckedBesideTampered(t *testing.T) {
	p, q := newParty(t), newParty(t)
	file := p.sign(t, plain(), ades.LevelB, nil)
	first := len(file)
	file = q.sign(t, file, ades.LevelB, nil)
	trust := p.trust
	trust.CRLs = q.trust.CRLs // only the second signer can be checked
	trust.Roots = append(trust.Roots[:1:1], q.trust.Roots...)

	// A digit near the end of the second signature value is changed.
	i := first + bytes.Index(file[first:], []byte("/Contents <")) + len("/Contents <")
	j := i + bytes.IndexByte(file[i:], '>') - 1
	for j > i && file[j] == '0' {
		j--
	}
	bad := bytes.Clone(file)
	if bad[j-4] == '1' {
		bad[j-4] = '2'
	} else {
		bad[j-4] = '1'
	}
	res, err := verifyWith(t, bad, pdf.VerifyOptions{VerifyOptions: trust})
	if !isUnchecked(res.Signatures[0].Err) {
		t.Fatalf("the first signature: %v", res.Signatures[0].Err)
	}
	if isUnchecked(err) || !errors.Is(err, onecrypto.ErrTampered) {
		t.Errorf("the file: %v", err)
	}
}

func TestUncheckedVisibleSignatures(t *testing.T) {
	p, q := newParty(t), newParty(t)
	shown := func(x float64) func(*pdf.SignOptions) {
		return func(o *pdf.SignOptions) { o.Rect = &onepdf.Rect{X0: x, Y0: 10, X1: x + 100, Y1: 60} }
	}
	file := q.sign(t, p.sign(t, plain(), ades.LevelB, shown(10)), ades.LevelB, shown(200))
	trust := p.trust
	trust.Roots = append(trust.Roots[:1:1], q.trust.Roots...)
	for name, crls := range map[string]int{"neither checked": 0, "first checked": 1} {
		trust.CRLs = p.trust.CRLs[:crls]
		o := pdf.VerifyOptions{VerifyOptions: trust}
		o.AllowNewVisibleSignatures = true
		res, err := verifyWith(t, file, o)
		if !isUnchecked(err) || errors.Is(err, pdf.ErrModified) {
			t.Errorf("%s: %v", name, err)
		}
		for _, s := range res.Signatures {
			if s.Valid() || !isUnchecked(s.Err) || s.DisallowedChanges {
				t.Errorf("%s: %s: %v %+v", name, s.Field, s.Err, s.Changes)
			}
		}
		// Where a new visible signature is not permitted, that is a fault.
		o.AllowNewVisibleSignatures = false
		if _, err := verifyWith(t, file, o); isUnchecked(err) || !errors.Is(err, pdf.ErrModified) {
			t.Errorf("%s, not permitted: %v", name, err)
		}
	}
}
