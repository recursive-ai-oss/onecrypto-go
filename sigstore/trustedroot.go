package sigstore

import (
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// Limits on the parts of one trusted root.
const (
	maxLogKeys               = 256
	maxAuthorities           = 64
	maxAuthorityCertificates = 16
)

// TrustedRoot is what a Sigstore deployment asks verifiers to trust. Whoever
// can alter it decides what verifies, so obtain it securely. It may be built
// by hand; a zero ValidFrom never matches.
type TrustedRoot struct {
	MediaType string
	// TransparencyLogs sign entry timestamps and checkpoints; CTLogs sign the
	// certificate timestamps in signing certificates.
	TransparencyLogs, CTLogs []LogKey
	// CertificateAuthorities issue signing certificates, and
	// TimestampAuthorities sign RFC 3161 time-stamps.
	CertificateAuthorities, TimestampAuthorities []Authority
}

// LogKey is the key of a log and the period in which it may be used.
type LogKey struct {
	BaseURL string
	// ID identifies the log. CheckpointID, when set, identifies the key in
	// checkpoint signature lines instead.
	ID, CheckpointID []byte
	// KeyDetails names the key encoding and signature algorithm, such as
	// "PKIX_ECDSA_P256_SHA_256". A key of an algorithm not known here is kept
	// and verifies nothing.
	KeyDetails string
	Key        []byte
	// ValidFrom and ValidUntil bound the key's use, both included. A zero
	// ValidUntil means no end.
	ValidFrom, ValidUntil time.Time
}

// Authority is a certificate authority or time-stamping authority.
type Authority struct {
	URI string
	// Certificates is a DER chain, ending with the certificate that is the
	// trust anchor.
	// When the chain of a time-stamping authority starts with a certificate
	// that is not a CA's, that certificate is the authority, and time-stamps
	// of any other do not count.
	Certificates [][]byte
	// ValidFrom and ValidUntil bound the authority's use, both included. A
	// zero ValidUntil means no end.
	ValidFrom, ValidUntil time.Time
}

// within reports whether t is in the closed period. A period without a start
// holds nothing, so that a missing bound is never read as unbounded.
func within(t, from, until time.Time) bool {
	// Time-stamps may carry a fraction of a second that a bound in whole
	// seconds does not mean to exclude.
	return !from.IsZero() && !t.Before(from) && (until.IsZero() || !t.Truncate(time.Second).After(until))
}

var trustedRootMediaTypes = []string{
	"application/vnd.dev.sigstore.trustedroot+json;version=0.1",
	"application/vnd.dev.sigstore.trustedroot+json;version=0.2",
	"application/vnd.dev.sigstore.trustedroot.v0.2+json",
}

// ParseTrustedRoot reads a trusted root (trusted_root.json). Every key and
// authority needs the start of its validity period. Repeated and unknown
// members are refused. Limits apply as in ParseBundle.
func ParseTrustedRoot(data []byte, limits policy.Limits) (*TrustedRoot, error) {
	doc, err := parseJSON(data, limits, "trusted root")
	if err != nil {
		return nil, err
	}
	r := &reader{what: "trusted root"}
	top := r.object(doc, "trusted root", "mediaType", "tlogs", "certificateAuthorities", "ctlogs", "timestampAuthorities")
	root := &TrustedRoot{MediaType: r.needText(top, "mediaType")}
	if r.err == nil && !contains(trustedRootMediaTypes, root.MediaType) {
		return nil, unsupported("trusted root media type")
	}
	logs := func(name string) []LogKey {
		var out []LogKey
		for _, v := range r.list(top, name, maxLogKeys) {
			m := r.object(v, name, "baseUrl", "hashAlgorithm", "publicKey", "logId", "checkpointKeyId", "operator")
			key := r.need(m, "publicKey", "rawBytes", "keyDetails", "validFor")
			k := LogKey{
				BaseURL:    r.text(m, "baseUrl"),
				ID:         r.needOctets(r.need(m, "logId", "keyId"), "keyId"),
				KeyDetails: r.needText(key, "keyDetails"),
				Key:        r.needOctets(key, "rawBytes"),
			}
			if id, ok := r.member(m, "checkpointKeyId", "keyId"); ok {
				k.CheckpointID = r.needOctets(id, "keyId")
			}
			// Logs hash their trees as RFC 6962 does; another hash would need
			// another verifier.
			if h := r.text(m, "hashAlgorithm"); h != "" && h != "SHA2_256" {
				k.KeyDetails = ""
			}
			k.ValidFrom, k.ValidUntil = r.period(key)
			out = append(out, k)
		}
		return out
	}
	authorities := func(name string) []Authority {
		var out []Authority
		for _, v := range r.list(top, name, maxAuthorities) {
			m := r.object(v, name, "subject", "uri", "certChain", "validFor", "operator")
			r.member(m, "subject", "organization", "commonName")
			a := Authority{URI: r.text(m, "uri")}
			chain := r.need(m, "certChain", "certificates")
			for _, c := range r.list(chain, "certificates", maxAuthorityCertificates) {
				der := r.needOctets(r.object(c, "certificates", "rawBytes"), "rawBytes")
				if r.err == nil {
					if _, err := pkix.ParseCertificate(der, nil); err != nil {
						r.fail("a certificate does not parse")
					}
				}
				a.Certificates = append(a.Certificates, der)
			}
			if len(a.Certificates) == 0 {
				r.fail("an authority has no certificate")
			}
			a.ValidFrom, a.ValidUntil = r.period(m)
			out = append(out, a)
		}
		return out
	}
	root.TransparencyLogs, root.CTLogs = logs("tlogs"), logs("ctlogs")
	root.CertificateAuthorities = authorities("certificateAuthorities")
	root.TimestampAuthorities = authorities("timestampAuthorities")
	if r.err != nil {
		return nil, r.err
	}
	return root, nil
}

// period reads a validFor range, whose start is required.
func (r *reader) period(m map[string]any) (from, until time.Time) {
	v := r.need(m, "validFor", "start", "end")
	from, until = r.moment(v, "start"), r.moment(v, "end")
	if from.IsZero() {
		r.fail("validFor has no start")
	}
	return from, until
}

func contains(list []string, s string) bool { return slices.Contains(list, s) }

func unsupported(what string) error {
	return errs.New(errs.ErrUnsupported, "sigstore: "+what+" not supported")
}
