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
	// with o.Roots as the only trust anchors, and accepting an unknown
	// revocation status. The error is nil only when every signature passes and
	// no change to the file is one they forbid. The entries, one for each
	// signature and document time-stamp in the order they were made, are
	// returned whenever the file can be read, with the error too.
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

// verifyPDF verifies the old signatures. An expired certificate is the usual
// reason to sign again, so a file that fails only for that is judged once more
// at the last instant at which all the expired ones were still valid.
func (f *fixer) verifyPDF(data []byte, vouchers []*pkix.Certificate) ([]PDFSignature, error) {
	o := PDFVerifyOptions{Time: f.q.Time, Policy: f.policy}
	for _, v := range vouchers {
		if c, err := x509.ParseCertificate(v.Raw); err == nil {
			o.Roots = append(o.Roots, c)
		}
	}
	first := o
	found, err := f.q.PDF.Verify(f.ctx, bytes.Clone(data), &first)
	if err == nil {
		return found, nil
	}
	expired := false
	for _, s := range found {
		if c := s.Certificate; c != nil && !s.DocumentTimestamp && c.NotAfter.Before(o.Time) {
			o.Time, expired = c.NotAfter, true
		}
	}
	if !expired {
		return found, err
	}
	if again, againErr := f.q.PDF.Verify(f.ctx, bytes.Clone(data), &o); againErr == nil {
		return again, nil
	}
	return found, err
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
