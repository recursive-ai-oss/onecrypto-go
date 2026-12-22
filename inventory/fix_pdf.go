package inventory

// Signing PDF files again. Reading, checking and writing them belongs to the
// caller's functions; who may be signed for is decided here.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// PDF is what [Fix] needs to sign a PDF file again. Both functions are
// required, and both are trusted: a Verify that passes a bad file, or leaves a
// signature out, has Fix sign what the caller never vouched for.
type PDF struct {
	// Verify checks the signatures of file and everything done to it since,
	// with o.Roots as the only trust anchors, as of o.Time, and accepting an
	// unknown revocation status. The error is nil only when every signature
	// passes and no change to the file is one they forbid. The entries, one for
	// each signature and document time-stamp in the order they were made, are
	// returned whenever the file can be read, with the error too. Why an entry
	// did not pass is its Err: [Fix] takes a failure for dealt with when it has
	// judged every entry that has one again, so a reason that no entry carries
	// must leave every Err nil.
	Verify func(ctx context.Context, file []byte, o *PDFVerifyOptions) ([]PDFSignature, error)
	// Sign returns file with a signature by signer appended as an incremental
	// update.
	Sign func(ctx context.Context, file []byte, signer cms.Signer, o *PDFSignOptions) ([]byte, error)
}

// PDFVerifyOptions is what the old signatures of a PDF file are judged by.
type PDFVerifyOptions struct {
	// Roots are the certificates the caller vouches with.
	Roots []*x509.Certificate
	// Time is the instant of verification.
	Time   time.Time
	Policy *policy.Policy
}

// PDFSignature is one signature of a PDF file.
type PDFSignature struct {
	// Certificate is the one the signature was verified with, nil when it could
	// not be verified with any.
	Certificate *pkix.Certificate
	// DocumentTimestamp says the entry is a document time-stamp, which signs
	// nothing in anybody's name.
	DocumentTimestamp bool
	// Added, when not empty, describes a permitted change made after this
	// signature that shows on a page: a filled field or an annotation.
	Added string
	// Err is why this signature did not pass, nil when it did.
	Err error
}

// PDFSignOptions is what the new signature of a PDF file is made with.
type PDFSignOptions struct {
	// Time is the claimed signing time.
	Time time.Time
	// Policy judges the algorithms of the new signature.
	Policy *policy.Policy
	// Timestamp, when not nil, obtains a signature time-stamp, as
	// [Request.Timestamp] does. A Sign that cannot add one must fail.
	Timestamp func(ctx context.Context, h crypto.Hash, digest []byte) ([]byte, error)
}

// maxPDFSignatures bounds the signatures of a file that is signed again.
const maxPDFSignatures = 64

// verifyPDF verifies the old signatures as of the time of the fix. An expired
// certificate is the usual reason to sign again, so a signature that fails and
// whose own certificate has expired is judged once more, at the last instant at
// which that certificate was valid. Every other one keeps the verdict of today:
// an earlier instant would also bring back algorithms the policy has since
// refused, and hide later revocations.
func (f *fixer) verifyPDF(data []byte, vouchers []*pkix.Certificate) ([]PDFSignature, error) {
	var roots []*x509.Certificate
	for _, v := range vouchers {
		if c, err := x509.ParseCertificate(v.Raw); err == nil {
			roots = append(roots, c)
		}
	}
	verify := func(at time.Time) ([]PDFSignature, error) {
		o := &PDFVerifyOptions{Roots: slices.Clone(roots), Time: at, Policy: f.policy}
		return f.q.PDF.Verify(f.ctx, bytes.Clone(data), o)
	}
	found, err := verify(f.q.Time)
	if err == nil || len(found) > maxPDFSignatures ||
		!slices.ContainsFunc(found, func(s PDFSignature) bool { return s.Err != nil }) {
		return found, err
	}
	// One run for each instant, however many signatures expired then.
	earlier := map[int64][]PDFSignature{}
	judged := slices.Clone(found)
	var remaining error
	for i, s := range found {
		if s.Err == nil {
			continue
		}
		if c := s.Certificate; c != nil && c.NotAfter.Before(f.q.Time) {
			again, ran := earlier[c.NotAfter.Unix()]
			if !ran {
				again, _ = verify(c.NotAfter)
				earlier[c.NotAfter.Unix()] = again
			}
			if len(again) == len(found) && again[i].Err == nil && again[i].DocumentTimestamp == s.DocumentTimestamp &&
				again[i].Certificate != nil && bytes.Equal(again[i].Certificate.Raw, c.Raw) {
				judged[i] = again[i]
				f.say(fmt.Sprintf("signature %d is judged as of %s, when its certificate expired",
					i+1, c.NotAfter.UTC().Format(time.DateOnly)))
				continue
			}
		}
		if remaining == nil {
			remaining = s.Err
		}
	}
	return judged, remaining
}

func (f *fixer) resignPDF(data []byte) error {
	hooks := f.q.PDF
	if hooks == nil || hooks.Verify == nil || hooks.Sign == nil {
		return refuse(UnsupportedInput, "signing a PDF file takes Request.PDF")
	}
	if f.q.Replace {
		return refuse(UnsupportedInput, "a PDF file keeps its old signatures: a new one is appended")
	}
	vouchers, err := f.signerVouchers()
	if err != nil {
		return err
	}
	found, verifyErr := f.verifyPDF(data, vouchers)
	if len(found) > maxPDFSignatures {
		return refuse(UnsupportedInput, "the file has too many signatures")
	}
	// The last signature of somebody.
	var last *PDFSignature
	for i := range found {
		s := &found[i]
		if s.DocumentTimestamp {
			continue
		}
		last = s
		name := "unknown"
		if c := s.Certificate; c != nil {
			name = fmt.Sprintf("%q, certificate SHA-256 %x", c.Subject.String(), sha256.Sum256(c.Raw))
		}
		f.say("original signer: " + name)
		if err := f.acceptSigner(name, s.Certificate, s.Certificate != nil, vouchers); err != nil {
			return err
		}
	}
	if last == nil {
		if verifyErr == nil {
			verifyErr = errors.New("the file has no signature to make again")
		}
		return failed(UnsupportedInput, verifyErr)
	}
	if err := f.original(verifyErr); err != nil {
		return err
	}
	if last.Added != "" {
		if f.q.Force == "" {
			return refuse(InvalidOriginal, "after the last signature, "+last.Added+": nobody signed that")
		}
		f.say("signed although after the last signature " + last.Added + "; forced: " + f.q.Force)
	}
	signer, made, err := f.cmsSigner(last.Certificate)
	if err != nil {
		return err
	}
	o := &PDFSignOptions{Time: f.q.Time, Policy: f.policy}
	if f.q.Timestamp != nil {
		if f.q.Apply {
			o.Timestamp = f.q.Timestamp
			f.say("the new signature is time-stamped; this fix does not itself judge trust in the authority")
		} else {
			f.say("the new signature would be time-stamped")
		}
	}
	signed, err := hooks.Sign(f.ctx, bytes.Clone(data), signer, o)
	if err != nil {
		return failed(UnsupportedInput, err)
	}
	if len(signed) <= len(data) || !bytes.HasPrefix(signed, data) {
		return refuse(UnsupportedInput, "the new signature was not appended to the file")
	}
	f.say("kept the old signatures")
	f.add(sameSuffix, signed, false)
	if made != nil {
		f.add(".cer", made.certificate, false)
		return f.addReplacement(keySuffix, made.key)
	}
	return nil
}
