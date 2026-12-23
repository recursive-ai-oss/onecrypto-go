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

// stamped gives the digest, with a hash function, of the octets a time-stamp
// should be over.
type stamped func(crypto.Hash) ([]byte, error)

// stampedOctets is the stamped form of octets put together when first asked
// for.
func stampedOctets(octets func() ([]byte, error)) stamped {
	return func(h crypto.Hash) ([]byte, error) {
		data, err := octets()
		if err != nil {
			return nil, err
		}
		return digest(h, data), nil
	}
}

// tokenHash returns the hash function of the imprint of a token.
func tokenHash(sd *cms.SignedData) (crypto.Hash, error) {
	info, err := tsp.ParseInfo(sd.Content, policy.Limits{})
	if err != nil {
		return 0, err
	}
	h := info.Hash()
	if h == 0 || !h.Available() {
		return 0, unsupported("time-stamp imprint algorithm")
	}
	return h, nil
}

func (v *standardValidator) token(data []byte, covered stamped, at time.Time) (*token, error) {
	if len(data) > maxToken {
		return nil, limited("time-stamp token size")
	}
	// Only what reads as a signed message is worth the work of putting
	// together what it should be over.
	sd, err := cms.ParseSignedData(data, v.opts.Policy.Limits)
	if err != nil {
		return nil, err
	}
	hash, err := tokenHash(sd)
	if err != nil {
		return nil, err
	}
	sum, err := covered(hash)
	if err != nil {
		return nil, err
	}
	o := &tsp.VerifyOptions{SignatureOnly: true, Validate: validate.Options{Policy: v.opts.Policy, Time: v.opts.Time}}
	for _, c := range v.ev.certs {
		o.Certificates = append(o.Certificates, c.full)
	}
	report, err := tsp.VerifyTokenDigest(data, hash, sum, o)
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
	if err := v.opts.Policy.Check(policy.HashAlgorithm(hash), policy.UseVerify, at).Err(); err != nil {
		return t, err
	}
	if subtle.ConstantTimeCompare(sum, report.Info.Digest) != 1 {
		return t, tampered("the time-stamp is over other data")
	}
	return t, nil
}

func digest(h crypto.Hash, data []byte) []byte {
	d := h.New()
	d.Write(data)
	return d.Sum(nil)
}
