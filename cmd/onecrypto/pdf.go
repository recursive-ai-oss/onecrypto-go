package main

// Verifying and signing the PDF files that 'fix re-sign' is given.

import (
	"cmp"
	"context"
	"errors"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/inventory"
	"recursiveai.org/go/onecrypto/pdf"
)

// pdfHooks hands package pdf to inventory. The password opens encrypted files.
func pdfHooks(password string) *inventory.PDF {
	return &inventory.PDF{
		Verify: func(ctx context.Context, file []byte, o *inventory.PDFVerifyOptions) ([]inventory.PDFSignature, error) {
			result, err := pdf.Verify(ctx, file, &pdf.VerifyOptions{Password: password, VerifyOptions: ades.VerifyOptions{
				Roots: o.Roots, Time: o.Time, Policy: o.Policy, AllowUnknownRevocation: true}})
			if result == nil {
				return nil, err
			}
			var out []inventory.PDFSignature
			for _, s := range result.Signatures {
				entry := inventory.PDFSignature{DocumentTimestamp: s.DocumentTimestamp}
				if !s.Valid() {
					entry.Err = cmp.Or(s.Error, errors.New("the signature did not pass"))
				}
				if s.Integrity == ades.Passed {
					entry.Certificate = s.PKIXCertificate
				}
				for _, c := range s.Changes {
					switch c.Kind {
					case pdf.ChangeContent, pdf.ChangeForm, pdf.ChangeAnnotation:
						entry.Added = c.Description
					}
				}
				// The list is cut off there, so what it does not show is unknown.
				if len(s.Changes) >= 256 {
					entry.Added = "more was changed than can be listed"
				}
				out = append(out, entry)
			}
			return out, err
		},
		Sign: func(ctx context.Context, file []byte, signer cms.Signer, o *inventory.PDFSignOptions) ([]byte, error) {
			options := &pdf.SignOptions{Password: password}
			options.SigningTime, options.Policy = o.Time, o.Policy
			if o.Timestamp != nil {
				options.Level, options.Timestamper = ades.LevelT, ades.TimestamperFunc(o.Timestamp)
			}
			return pdf.Sign(ctx, file, signer, options)
		},
	}
}
