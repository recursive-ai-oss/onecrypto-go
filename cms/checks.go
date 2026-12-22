package cms

import "strconv"

// CheckStatus is how one check of a signer came out.
type CheckStatus uint8

// The check statuses.
const (
	// CheckPassed means the rule holds.
	CheckPassed CheckStatus = iota
	// CheckWarning means it was accepted and is weak or deprecated.
	CheckWarning
	// CheckFailed means the rule does not hold.
	CheckFailed
	// CheckUnsupported means the rule could not be judged.
	CheckUnsupported
	// CheckRevocationUnknown is a chain that reaches a root, with nothing
	// known about revocation.
	CheckRevocationUnknown
)

// String returns a short lower-case name.
func (s CheckStatus) String() string {
	switch s {
	case CheckPassed:
		return "passed"
	case CheckWarning:
		return "warning"
	case CheckFailed:
		return "failed"
	case CheckUnsupported:
		return "unsupported"
	case CheckRevocationUnknown:
		return "revocation-unknown"
	}
	return "CheckStatus(" + strconv.Itoa(int(s)) + ")"
}

// Check is one rule that was looked at for a signer. It reports; what counts
// is SignerResult.SignatureValid and Chain, and the error of the verification.
//
// Rule is one of "signer-certificate", "digest-algorithm", "attributes",
// "stripped-attributes", "content-type", "message-digest", "signature",
// "signing-time", "algorithm-protection", "signing-certificate",
// "key-strength", "key-usage", "policy", "chain", "countersignatures" and, for
// a countersignature that could not be read, "countersignature". A rule that
// does not apply, or was never reached, has no entry.
//
// "countersignatures" fails when one of them is not valid or, where trust is
// decided, not trusted. A failed "key-usage" or "countersignatures" check does not by itself make
// verification fail when no trust is decided, and countersignatures never do:
// a caller that depends on either must look here.
type Check struct {
	Rule   string
	Status CheckStatus
	// Reference is the clause the rule comes from, where there is one.
	Reference string
	// Err says why the rule failed.
	Err error
}

// note records the outcome of a rule, keeping the worst of several.
func (r *SignerResult) note(rule, reference string, status CheckStatus, err error) {
	for i := range r.Checks {
		if c := &r.Checks[i]; c.Rule == rule {
			if severity(status) > severity(c.Status) {
				*c = Check{rule, status, reference, err}
			}
			return
		}
	}
	r.Checks = append(r.Checks, Check{rule, status, reference, err})
}

func severity(s CheckStatus) int {
	switch s {
	case CheckWarning:
		return 1
	case CheckRevocationUnknown:
		return 2
	case CheckUnsupported:
		return 3
	case CheckFailed:
		return 4
	}
	return 0
}
