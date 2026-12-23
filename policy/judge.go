package policy

import (
	"strconv"
	"time"
)

// CheckCipher judges a cipher for a use. authenticated says that integrity of
// the data is protected, by the mode or by something beside it. Without that
// the decision rejects, unless the policy allows unauthenticated data for the
// direction of use, in which case it flags.
func (p *Policy) CheckCipher(alg Algorithm, authenticated bool, use Use, at time.Time) Decision {
	if p == nil {
		p = standard
	}
	d := p.rule(alg, use, at)
	if d.Verdict != Rejected && !authenticated {
		if use.isNew() && p.AllowUnauthenticatedEncryption || !use.isNew() && p.AllowUnauthenticatedDecryption {
			d.Verdict = Flagged
		} else {
			d.Verdict = Rejected
		}
		d.Reason, d.Reference = "the data has no integrity protection", "RFC 9580 5.7"
		// The opt-in is the caller's own, so FlagAsRejected does not undo it.
		if d.Verdict == Flagged && p.FlagAsRejected {
			d.Verdict = Rejected
		}
	}
	return p.finish(d)
}

// CheckTag judges the length, in octets, of the authentication tag used with
// an AEAD cipher. It rejects less than MinTagBytes (12 when that is zero) and
// more than 16, and flags less than 12.
func (p *Policy) CheckTag(alg Algorithm, octets int, use Use, at time.Time) Decision {
	if p == nil {
		p = standard
	}
	d := p.rule(alg, use, at)
	if d.Verdict == Rejected {
		return p.finish(d)
	}
	minimum := p.MinTagBytes
	if minimum <= 0 {
		minimum = 12
	}
	const reference = "NIST SP 800-38D; RFC 5084 3.2"
	switch {
	case octets < minimum || octets > 16:
		d.Verdict, d.Reference = Rejected, reference
		d.Reason = "tag of " + strconv.Itoa(octets) + " octets"
	case octets < 12:
		d.Verdict, d.Reference = Flagged, reference
		d.Reason = "a short tag is easy to forge"
	}
	return p.finish(d)
}

// CheckKDF judges a password-based key derivation and its cost: the iteration
// count for PBKDF2 and iterated S2K, the memory in KiB for Argon2, N*r*p for
// scrypt and the rounds for bcrypt_pbkdf. use is UseEncrypt for protecting new
// data and UseDecrypt for reading existing data. A cost beyond the limits of the
// policy is rejected. Deriving keys does not call this: the packages that
// read files bound the cost with the policy's Limits.
func (p *Policy) CheckKDF(kdf Algorithm, cost int64, use Use, at time.Time) Decision {
	if p == nil {
		p = standard
	}
	d := p.rule(kdf, use, at)
	if d.Verdict == Rejected {
		return p.finish(d)
	}
	l := p.Limits.WithDefaults()
	var over bool
	switch kdf {
	case PBKDF2:
		over = cost > int64(l.MaxPBKDF2Iterations)
	case Argon2:
		over = cost > l.MaxKDFMemory/1024
	case Scrypt:
		over = cost > l.MaxScryptWork
	case BcryptPBKDF:
		over = cost > int64(l.MaxBcryptRounds)
	}
	switch {
	case over || cost < 0:
		d.Verdict, d.Reference = Rejected, "resource limit"
		d.Reason = "cost of " + strconv.FormatInt(cost, 10) + " is beyond the limit"
	case kdf == PBKDF2 && cost < int64(p.MinPBKDF2Iterations) && use.isNew():
		d.Verdict, d.Reference = Rejected, "NIST SP 800-132 5.2"
		d.Reason = "fewer than " + strconv.Itoa(p.MinPBKDF2Iterations) + " PBKDF2 iterations"
	case kdf == PBKDF2 && cost < int64(max(p.MinPBKDF2Iterations, 10_000)):
		d.Verdict, d.Reference = Flagged, "NIST SP 800-132 5.2"
		d.Reason = "few PBKDF2 iterations"
	}
	return p.finish(d)
}
