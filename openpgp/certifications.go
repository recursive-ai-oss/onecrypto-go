package openpgp

import (
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// UserIDState is a user ID as judged at one instant.
type UserIDState struct {
	// Signature is the self-certification in force, nil when the user ID is
	// not bound: it has none, or it is expired or revoked.
	Signature *packet.Signature
	// Expired and Revoked say why a self-certified user ID is not bound.
	Expired, Revoked bool
	// LimitReached reports that judging the user ID stopped at a bound on the
	// work (see [Key.State]), and that it is not bound for that reason. Expired
	// and Revoked are then false.
	LimitReached bool
}

// UserIDState judges a user ID of the certificate at the instant at (zero
// means now) under the policy (nil means policy.Standard). It says nothing
// about the key: see [Key.State].
func (c *Certificate) UserIDState(u *UserID, at time.Time, p *policy.Policy) UserIDState {
	j := c.judge(at, time.Time{}, p)
	if s := j.userBinding(u); s != nil {
		return UserIDState{Signature: s}
	}
	if j.userLimit != "" {
		return UserIDState{LimitReached: true}
	}
	j.checks = 0
	s := j.inForce(u.Signatures, nil, u, certificationTypes...)
	switch {
	// What was left unchecked may say anything.
	case j.over || s == nil && j.exhausted:
		return UserIDState{LimitReached: true}
	case s == nil:
		return UserIDState{}
	case signatureExpired(s, j.at):
		return UserIDState{Expired: true}
	}
	return UserIDState{Revoked: true}
}

// VerifyCertification checks a signature that issuer made about this
// certificate: a certification or its revocation over the user ID u, or, with a
// nil u, a direct key signature or a key revocation. It checks the signature
// and the policy (nil means policy.Standard) only. Whether the signature is in
// its lifetime, and whether the issuer's key was fit to make it, is for the
// caller to judge. Revocations are accepted whatever their digest.
func (c *Certificate) VerifyCertification(u *UserID, s *packet.Signature, issuer *Certificate, p *policy.Policy) error {
	var fits bool
	if u == nil {
		fits = s.Type == packet.SigDirectKey || s.Type == packet.SigKeyRevocation
	} else {
		fits = s.Type == packet.SigCertificationRevocation || slices.Contains(certificationTypes, s.Type)
	}
	if !fits || issuer == nil {
		return malformed("certification")
	}
	if p == nil {
		p = stdpolicy.Get()
	}
	return verifyKeySignature(issuer.Primary, c.Primary, s, nil, u, p, time.Now())
}
