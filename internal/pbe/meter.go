// Package pbe is the password-based encryption of the key containers: PBES2
// and PBKDF2 (RFC 8018), the PKCS #12 schemes and derivation (RFC 7292) and
// the older schemes that are still read.
package pbe

import (
	"math"
	"strconv"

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
}

// NewMeter returns a meter for l, with defaults filled in.
func NewMeter(l policy.Limits) *Meter { return &Meter{Limits: l.WithDefaults()} }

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
	m.iterations += n
	return nil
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
	m.work += w
	return nil
}
