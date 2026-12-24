// Package pbe is the password-based encryption of the key containers: PBES2
// and PBKDF2 (RFC 8018), the PKCS #12 schemes and derivation (RFC 7292) and
// the older schemes that are still read.
package pbe

import (
	"math"
	"slices"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

// Meter holds the limits of one call and counts the derivation work done under
// them, so that a file with many encrypted parts is bounded like a file with
// one.
type Meter struct {
	Limits     policy.Limits
	iterations int64
	work       int64
	// Total, when set, is a further bound shared with other calls.
	Total *Total
	// Warnings collects what was weak or legacy in the protection met so far.
	Warnings []policy.Decision
}

// NewMeter returns a meter for l, with defaults filled in.
func NewMeter(l policy.Limits) *Meter { return &Meter{Limits: l.WithDefaults()} }

// Total is derivation work that several calls share, so that many files are
// bounded like one. One PBKDF2 or PKCS #12 iteration costs one unit, and so
// does one unit of scrypt's N*r*p: the two take about as long.
type Total struct {
	Left int64
	// Refused is set when a derivation did not fit in what was left.
	Refused bool
}

// PKCS12 is pkcs12.Parse under a shared total; the result is a *pkcs12.File.
// Package pkcs12 sets it, so that it need not be part of that package's API.
var PKCS12 func(data, password []byte, l policy.Limits, total *Total) (any, error)

// spend takes n units from the shared total, before they are worked.
func (m *Meter) spend(n int64) error {
	if m.Total == nil {
		return nil
	}
	if n > m.Total.Left {
		m.Total.Refused = true
		return limit("total key derivation work")
	}
	m.Total.Left -= n
	return nil
}

func limit(what string) error {
	return errs.New(errs.ErrLimit, "onecrypto: "+what+" limit exceeded")
}

// Salt checks the length of a salt read from a file.
func (m *Meter) Salt(salt []byte) error {
	if len(salt) > m.Limits.MaxSaltSize {
		return limit("salt size (" + strconv.Itoa(len(salt)) + " bytes)")
	}
	return nil
}

// Iterations adds n iterations of PBKDF2 or of the PKCS #12 derivation to the
// work of the call and fails when the total exceeds the limit.
func (m *Meter) Iterations(n int64) error {
	if n < 1 {
		return errs.New(errs.ErrFormat, "onecrypto: iteration count below 1")
	}
	if n > int64(m.Limits.MaxPBKDF2Iterations)-m.iterations {
		return limit("key derivation iteration")
	}
	if err := m.spend(n); err != nil {
		return err
	}
	m.iterations += n
	// Only low counts are judged: the policy's own ceiling would otherwise
	// refuse a count that the caller's limits allow.
	if n < 10_000 {
		var p *policy.Policy
		m.warn(p.CheckKDF(policy.PBKDF2, n, policy.UseDecrypt, time.Time{}))
	}
	return nil
}

// Flag records what policy.Standard says of an algorithm that protected data
// being read, unless it accepts it.
func (m *Meter) Flag(alg policy.Algorithm) {
	var p *policy.Policy
	m.warn(p.Check(alg, policy.UseDecrypt, time.Time{}))
}

func (m *Meter) warn(d policy.Decision) {
	if d.Verdict == policy.Accepted || slices.ContainsFunc(m.Warnings, func(w policy.Decision) bool {
		return w.Algorithm == d.Algorithm && w.Reason == d.Reason
	}) {
		return
	}
	m.Warnings = append(m.Warnings, d)
}

func (m *Meter) scryptWork(n, r, p int64) error {
	w := n
	for _, f := range []int64{r, p} {
		if w > math.MaxInt64/f {
			return limit("scrypt work")
		}
		w *= f
	}
	if w > m.Limits.MaxScryptWork-m.work {
		return limit("scrypt work")
	}
	if err := m.spend(w); err != nil {
		return err
	}
	m.work += w
	return nil
}
