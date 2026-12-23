package sigstore

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/tsp"
)

// Identity is whom a signing certificate must name: the subject alternative
// name (an email address, URI or user name) and the OIDC issuer that vouched
// for it. Both are compared exactly.
type Identity struct {
	Subject, Issuer string
}

// VerifyOptions says what to trust and whom to expect. Root and exactly one of
// Identity, PublicKey and AllowAnyIdentity are required.
type VerifyOptions struct {
	// Root is the trusted root of the deployment that signed.
	Root *TrustedRoot
	// Identity is the expected signer of a bundle with a certificate.
	Identity *Identity
	// PublicKey is the expected key of a bundle that names a bare key: an
	// ECDSA, RSA or Ed25519 key of the standard library.
	PublicKey crypto.PublicKey
	// AllowAnyIdentity accepts whoever the certificate names. The report says that
	// no identity was checked; the caller must check Subject and Issuer, or
	// know no more than that somebody signed.
	AllowAnyIdentity bool
	// AllowMissingLogEntry accepts a bundle with no transparency log entry,
	// leaving a time-stamp as the only evidence of time. Entries that are
	// present must hold all the same.
	AllowMissingLogEntry bool
	// Policy judges algorithms and keys, and bounds the work. Nil means
	// policy.Standard.
	Policy *policy.Policy
}

// Verify reads a bundle and checks that it signs the artifact and was made by
// id, trusting root. The error is nil only when every check passed.
//
// A bundle may be an attestation rather than a signature of the artifact, and
// Verify accepts one of any kind that is about the artifact: a failed test
// result or a vulnerability report passes like a statement of provenance. When
// [Report.PayloadType] is not empty, check it and [Report.PredicateType]
// against what you expect.
//
// For other options, or an artifact that is not in memory, use ParseBundle and
// Bundle.Verify.
func Verify(bundle, artifact []byte, root *TrustedRoot, id Identity) (*Report, error) {
	b, err := ParseBundle(bundle, policy.Limits{})
	if err != nil {
		return nil, err
	}
	return b.Verify(ArtifactBytes(artifact), &VerifyOptions{Root: root, Identity: &id})
}

// Verify checks the bundle against the artifact. The error is nil only when no
// check failed; the report is returned with the error whenever the checks ran,
// and says which of them failed. It is nil when the options are unusable or the
// artifact could not be read.
//
// A bundle of version 0.1 needs a signed entry timestamp from the log and a
// later one an inclusion proof; whatever an entry carries of either must hold.
// Every log entry and time-stamp present must verify.
//
// A DSSE envelope carries the payload it signs. The artifact is still required
// and must be that payload, or be named by the statement in it, so a caller's
// file that is identical to an embedded payload passes.
func (b *Bundle) Verify(artifact Artifact, o *VerifyOptions) (*Report, error) {
	if b == nil || (b.Message == nil) == (b.Envelope == nil) {
		return nil, malformed("bundle")
	}
	if o == nil || o.Root == nil {
		return nil, errs.New(errs.ErrPolicy, "sigstore: no trusted root")
	}
	asked := 0
	for _, set := range []bool{o.Identity != nil, o.PublicKey != nil, o.AllowAnyIdentity} {
		if set {
			asked++
		}
	}
	if asked != 1 || o.Identity != nil && (o.Identity.Subject == "" || o.Identity.Issuer == "") {
		return nil, errs.New(errs.ErrPolicy, "sigstore: state the identity, with subject and issuer, or the key to expect, or AllowAnyIdentity")
	}
	if len(b.LogEntries) > maxLogEntries || len(b.Timestamps) > maxTimestamps || len(b.Certificates) > maxBundleCertificates {
		return nil, overLimit("bundle")
	}
	p := o.Policy
	if p == nil {
		p = stdpolicy.Get()
	}
	r := newReport()
	s := &signed{}

	// The signer's key: from the certificate, or the caller's.
	var leaf *pkix.Certificate
	var extra []*pkix.Certificate
	var key crypto.PublicKey
	if len(b.Certificates) > 0 {
		certs, err := parseCertificates(b.Certificates)
		if err != nil {
			r.fail(CheckCertificate, errs.ErrFormat, err.Error())
		} else {
			leaf, extra = certs[0], certs[1:]
			s.certs = leaf.Raw
			if key, err = leaf.PublicKey.Key(); err != nil {
				r.fail(CheckSignature, errs.ErrUnsupported, err.Error())
			}
		}
	} else {
		r.notApplicable(CheckCertificate, "the bundle names a bare key")
		r.notApplicable(CheckCertificateTimestamp, "the bundle names a bare key")
		if o.PublicKey != nil {
			spki, err := x509.MarshalPKIXPublicKey(o.PublicKey)
			if err != nil {
				return nil, unsupported("type of public key")
			}
			key, s.spki = o.PublicKey, spki
		}
	}
	s.key = key

	// The artifact and the signature over it.
	_, isEd25519 := key.(ed25519.PublicKey)
	c, err := artifact.read(isEd25519 && b.Message != nil, p.Limits)
	if err != nil {
		return nil, err
	}
	var signature []byte
	var checked content
	declared := ""
	if m := b.Message; m != nil {
		signature, checked, declared = m.Signature, c, m.DigestAlgorithm
		s.digests = c.digests
		if m.DigestAlgorithm == "" {
			r.pass(CheckArtifact)
		} else if d := c.digests[digestNames[m.DigestAlgorithm]]; d == nil {
			r.fail(CheckArtifact, errs.ErrUnsupported, "the bundle's digest algorithm cannot be compared with the artifact given")
		} else if !bytes.Equal(d, m.Digest) {
			r.fail(CheckArtifact, errs.ErrTampered, "the artifact is not the one the bundle describes")
		} else {
			r.pass(CheckArtifact)
		}
	} else {
		signature = b.Envelope.Signature
		pae := preAuthentication(b.Envelope)
		checked, _ = ArtifactBytes(pae).read(false, p.Limits)
		s.digests, s.payload = checked.digests, b.Envelope.Payload
		if s.payload == nil {
			s.payload = []byte{}
		}
		predicate, err := envelopeNames(b.Envelope, c, p.Limits)
		r.PayloadType, r.PredicateType = b.Envelope.PayloadType, predicate
		if err != nil {
			r.fail(CheckArtifact, categoryOf(err), err.Error())
		} else {
			r.pass(CheckArtifact)
		}
	}
	s.signature = signature

	// Time first: everything else is judged at it.
	keys, entryTimes := b.logTimes(r, o.Root, p)
	stamped := b.verifyTimestamps(r, o.Root, p, signature)
	for _, t := range entryTimes {
		if !t.IsZero() {
			r.Times = append(r.Times, VerifiedTime{Time: t, Source: FromLog})
		}
	}
	r.Times = append(r.Times, stamped...)
	if len(r.Times) == 0 {
		r.fail(CheckSigningTime, errs.ErrPolicy, "no signed entry timestamp or time-stamp says when the signature was made")
	} else {
		r.pass(CheckSigningTime)
		r.Time = r.Times[0].Time
	}

	at := r.Time
	if at.IsZero() {
		at = time.Now()
	}
	switch {
	case key == nil:
		r.skip(CheckSignature, "no key to verify with")
	default:
		err := p.CheckKey(key, policy.UseVerify, at).Err()
		// The key comes from a certificate not yet validated, and the cost of
		// an RSA verification grows with the size of its modulus.
		if k, ok := key.(*rsa.PublicKey); ok && k.N.BitLen() > p.Limits.WithDefaults().MaxRSABits {
			err = overLimit("RSA modulus")
		}
		if err == nil {
			err = verifyWith(key, checked, signature, declared)
		}
		if err != nil {
			r.fail(CheckSignature, categoryOf(err), err.Error())
		} else {
			r.pass(CheckSignature)
		}
	}

	b.verifyLog(r, s, keys, entryTimes, stamped, o.AllowMissingLogEntry, p)

	switch {
	case leaf == nil:
	case len(r.Times) == 0:
		r.skip(CheckCertificate, "no time to judge the certificate at")
		r.skip(CheckCertificateTimestamp, "no validated path")
	default:
		issuer, err := signingPath(leaf, extra, o.Root, r.Times, p)
		if err != nil {
			r.fail(CheckCertificate, categoryOf(err), err.Error())
			r.skip(CheckCertificateTimestamp, "no validated path")
			break
		}
		r.pass(CheckCertificate)
		if err := verifyCertificateTimestamp(leaf, issuer, o.Root, p); err != nil {
			r.fail(CheckCertificateTimestamp, categoryOf(err), err.Error())
		} else {
			r.pass(CheckCertificateTimestamp)
		}
	}

	b.verifyIdentity(r, leaf, o)
	err = r.Err()
	return r, err
}

func categoryOf(err error) error {
	for _, c := range []error{errs.ErrPolicy, errs.ErrUnsupported, errs.ErrLimit, errs.ErrFormat, errs.ErrWrongKey} {
		if errors.Is(err, c) {
			return c
		}
	}
	return errs.ErrTampered
}

func (b *Bundle) verifyIdentity(r *Report, leaf *pkix.Certificate, o *VerifyOptions) {
	if leaf == nil {
		switch {
		case len(b.Certificates) > 0:
			r.fail(CheckIdentity, errs.ErrFormat, "the signing certificate cannot be read")
		case o.PublicKey != nil:
			// The signature check is what binds the key.
			if r.Result(CheckSignature).Status == Passed {
				r.pass(CheckIdentity)
				r.IdentityChecked = true
			}
		default:
			r.fail(CheckIdentity, errs.ErrWrongKey, "the bundle names a bare key; give the public key to expect")
		}
		return
	}
	subjects, issuer, err := identities(leaf)
	if err != nil {
		r.fail(CheckIdentity, errs.ErrFormat, err.Error())
		return
	}
	if len(subjects) > 0 {
		r.Subject = subjects[0]
	}
	r.Issuer = issuer
	switch {
	case o.PublicKey != nil:
		r.fail(CheckIdentity, errs.ErrWrongKey, "a public key was expected and the bundle has a certificate")
	case o.AllowAnyIdentity:
		r.skip(CheckIdentity, "any identity was accepted")
	case !slices.Contains(subjects, o.Identity.Subject):
		r.fail(CheckIdentity, errs.ErrPolicy, "the certificate does not name the expected subject")
	case issuer != o.Identity.Issuer:
		r.fail(CheckIdentity, errs.ErrPolicy, "the certificate's issuer of identity is not the expected one")
	default:
		r.Subject = o.Identity.Subject
		r.pass(CheckIdentity)
		r.IdentityChecked = true
	}
}

// logTimes finds each entry's log key and verifies the signed entry timestamps,
// which are what vouch for integrated times. The times are zero where there is
// none.
func (b *Bundle) logTimes(r *Report, root *TrustedRoot, p *policy.Policy) ([][]LogKey, []time.Time) {
	keys := make([][]LogKey, len(b.LogEntries))
	times := make([]time.Time, len(b.LogEntries))
	for i := range b.LogEntries {
		e := &b.LogEntries[i]
		for _, k := range root.TransparencyLogs {
			if bytes.Equal(k.ID, e.LogID) {
				keys[i] = append(keys[i], k)
			}
		}
		if e.SignedEntryTimestamp == nil {
			continue
		}
		at := time.Unix(e.IntegratedTime, 0).UTC()
		err := errs.New(errs.ErrPolicy, "sigstore: no key of the entry's log was valid at its time")
		for _, k := range keys[i] {
			if !within(at, k.ValidFrom, k.ValidUntil) {
				continue
			}
			if err = verifyEntryTimestamp(e, k, p); err == nil {
				times[i] = at
				break
			}
		}
		if err != nil {
			r.fail(CheckLog, categoryOf(err), err.Error())
		}
	}
	return keys, times
}

func (b *Bundle) verifyLog(r *Report, s *signed, keys [][]LogKey, entryTimes []time.Time, stamped []VerifiedTime, optional bool, p *policy.Policy) {
	if len(b.LogEntries) == 0 {
		if optional {
			r.skip(CheckLog, "no entry, which was allowed")
			r.skip(CheckLogEntry, "no entry, which was allowed")
		} else {
			r.fail(CheckLog, errs.ErrPolicy, "the bundle has no transparency log entry")
			r.skip(CheckLogEntry, "no entry")
		}
		return
	}
	if s.certs == nil && s.spki == nil {
		r.skip(CheckLogEntry, "no key to compare the entries with")
	}
	for i := range b.LogEntries {
		e := &b.LogEntries[i]
		if len(keys[i]) == 0 {
			r.fail(CheckLog, errs.ErrPolicy, "the entry is from a log the trusted root does not have")
		}
		old := b.MediaType == bundleMediaTypes[0]
		switch {
		case old && e.SignedEntryTimestamp == nil:
			r.fail(CheckLog, errs.ErrPolicy, "a version 0.1 entry has no signed entry timestamp")
		case !old && e.Proof == nil:
			r.fail(CheckLog, errs.ErrPolicy, "the entry has no inclusion proof")
		}
		if e.Proof != nil && len(keys[i]) > 0 {
			// The log's key must have been valid when the signature was made.
			at := []time.Time{entryTimes[i]}
			if entryTimes[i].IsZero() {
				at = at[:0]
				for _, t := range stamped {
					at = append(at, t.Time)
				}
			}
			err := errs.New(errs.ErrPolicy, "sigstore: no key of the entry's log was valid at a verified time")
			for _, k := range keys[i] {
				if len(at) == 0 || slices.ContainsFunc(at, func(t time.Time) bool { return !within(t, k.ValidFrom, k.ValidUntil) }) {
					continue
				}
				if err = verifyInclusion(e, k, p, at[0]); err == nil {
					break
				}
			}
			if err != nil {
				r.fail(CheckLog, categoryOf(err), err.Error())
			}
		}
		if err := checkBody(e, s, p.Limits); err != nil && (s.certs != nil || s.spki != nil) {
			r.fail(CheckLogEntry, categoryOf(err), err.Error())
		}
	}
	r.pass(CheckLog)
	if s.certs != nil || s.spki != nil {
		r.pass(CheckLogEntry)
	}
}

// verifyTimestamps checks every time-stamp over the signature against the
// authorities of the trusted root.
func (b *Bundle) verifyTimestamps(r *Report, root *TrustedRoot, p *policy.Policy, signature []byte) []VerifiedTime {
	if len(b.Timestamps) == 0 {
		r.skip(CheckTimestamps, "the bundle has none")
		return nil
	}
	var out []VerifiedTime
	for _, data := range b.Timestamps {
		t, err := verifyTimestamp(data, root, p, signature)
		if err != nil {
			r.fail(CheckTimestamps, categoryOf(err), err.Error())
			continue
		}
		out = append(out, VerifiedTime{Time: t, Source: FromTimestamp})
	}
	r.pass(CheckTimestamps)
	return out
}

// The imprint hashes of a time-stamp of a signature.
var imprintHashes = []asn1.ObjectIdentifier{
	{2, 16, 840, 1, 101, 3, 4, 2, 1}, // SHA-256
	{2, 16, 840, 1, 101, 3, 4, 2, 2}, // SHA-384
	{2, 16, 840, 1, 101, 3, 4, 2, 3}, // SHA-512
}

func verifyTimestamp(data []byte, root *TrustedRoot, p *policy.Policy, signature []byte) (time.Time, error) {
	parsed, err := tsp.ParseResponse(data, policy.Limits{})
	if err != nil {
		return time.Time{}, err
	}
	if parsed.Token == nil || !parsed.Bare && parsed.Status != tsp.Granted && parsed.Status != tsp.GrantedWithMods {
		return time.Time{}, errs.New(errs.ErrPolicy, "sigstore: the time-stamp was not granted")
	}
	last := errs.New(errs.ErrPolicy, "sigstore: no time-stamping authority of the trusted root vouches for the time-stamp")
	for _, a := range root.TimestampAuthorities {
		chain, err := parseCertificates(a.Certificates)
		if err != nil || len(chain) == 0 {
			continue
		}
		report, err := tsp.VerifyToken(parsed.Token, signature, &tsp.VerifyOptions{
			Validate: validate.Options{
				Anchors:       validate.Anchors(chain[len(chain)-1]),
				Intermediates: chain[:len(chain)-1],
				Policy:        p,
				// The trusted root names the authority and its period; its
				// certificates come with no revocation data.
				Revocation: validate.RequireNone,
			},
			Certificates: chain[:1],
		})
		if report != nil && report.Failed(tsp.RuleImprint) {
			return time.Time{}, errs.New(errs.ErrTampered, "sigstore: the time-stamp is over something other than the signature")
		}
		if err != nil {
			last = errs.New(categoryOf(err), "sigstore: "+err.Error())
			continue
		}
		// A chain may list the authority's own certificate: then only its
		// time-stamps count, not those of others under the same anchor.
		if !isCA(chain[0]) && (report.Signer == nil || !bytes.Equal(report.Signer.Raw, chain[0].Raw)) {
			continue
		}
		if report.Info == nil || report.Trust != tsp.Trusted && report.Trust != tsp.TrustedUnrevokedUnknown ||
			!within(report.Info.Time, a.ValidFrom, a.ValidUntil) {
			continue
		}
		for _, id := range imprintHashes {
			if id.Equal(report.Info.HashAlgorithm.Algorithm) {
				return report.Info.Time, nil
			}
		}
		return time.Time{}, unsupported("time-stamp hash")
	}
	return time.Time{}, last
}

func isCA(c *pkix.Certificate) bool {
	bc, err := c.Extensions.BasicConstraints()
	return err == nil && bc != nil && bc.CA
}
