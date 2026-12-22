package ades

// RFC 3161 time-stamp tokens.

import (
	"crypto"
	"crypto/subtle"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/tsp"
)

// token is a time-stamp token whose signature verified under the certificate
// of signer and whose imprint was compared. Whether that authority is to be
// trusted is a separate question.
type token struct {
	time   time.Time
	signer *certificate
}

const maxToken = 1 << 20

func (v *standardValidator) token(data []byte, covered func() ([]byte, error), at time.Time) (*token, error) {
	if len(data) > maxToken {
		return nil, limited("time-stamp token size")
	}
	// Only what reads as a signed message is worth the work of putting
	// together what it should be over.
	sd, err := cms.ParseSignedData(data, v.opts.Policy.Limits)
	if err != nil {
		return nil, err
	}
	input, err := covered()
	if err != nil {
		return nil, err
	}
	o := &tsp.VerifyOptions{SignatureOnly: true, Validate: validate.Options{Policy: v.opts.Policy, Time: v.opts.Time}}
	for _, c := range v.ev.certs {
		o.Certificates = append(o.Certificates, c.full)
	}
	report, err := tsp.VerifyToken(data, input, o)
	// A token over other data is still read, and judged below.
	if err != nil && (report == nil || slices.ContainsFunc(report.Findings, func(f tsp.Finding) bool {
		return !f.Warning && f.Rule != tsp.RuleImprint
	})) {
		return nil, err
	}
	// RFC 3161 section 2.4.2: a critical extension that is not understood.
	for _, e := range report.Info.Extensions {
		if e.Critical {
			return nil, unsupported("critical time-stamp extension")
		}
	}
	for _, c := range sd.Certificates {
		if _, err := v.ev.addCertificate(c.Raw, true); err != nil {
			v.ev.note(err)
		}
	}
	for _, info := range sd.CRLs {
		if err := v.ev.addRevocationInfo(info); err != nil {
			v.ev.note(err)
		}
	}
	t := &token{time: report.Info.Time, signer: v.held(report.Signer)}
	if t.signer == nil {
		return nil, unsupported("certificate of the time-stamp not readable")
	}
	hash := report.Info.Hash()
	if hash == 0 || !hash.Available() {
		return nil, unsupported("time-stamp imprint algorithm")
	}
	if err := v.opts.Policy.Check(policy.HashAlgorithm(hash), policy.Verify, at).Err(); err != nil {
		return t, err
	}
	if subtle.ConstantTimeCompare(digest(hash, input), report.Info.Digest) != 1 {
		return t, tampered("the time-stamp is over other data")
	}
	return t, nil
}

func digest(h crypto.Hash, data []byte) []byte {
	d := h.New()
	d.Write(data)
	return d.Sum(nil)
}
