package argon2

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// The PHC string format is the usual way to store an Argon2 password hash:
//
//	$argon2id$v=19$m=65536,t=3,p=4$salt$hash
//
// with salt and hash in base64 without padding.

const (
	// maxPHCLen bounds the strings [ParsePHC] reads.
	maxPHCLen = 4096
	// The shortest salt and hash of a PHC string.
	minPHCSalt = 8
	minPHCHash = 4

	defaultSaltLen = 16
	defaultHashLen = 32
)

// PHC is an Argon2 password hash with the parameters that made it.
type PHC struct {
	// Params holds the variant and the cost. The string format carries no
	// secret, and associated data is not supported.
	Params Params
	Salt   []byte // at least 8 bytes
	Hash   []byte // at least 4 bytes
}

// PHCReason says why a PHC string was refused.
type PHCReason string

// The reasons.
const (
	PHCMalformed   PHCReason = "malformed"   // not the fields of the format
	PHCAlgorithm   PHCReason = "algorithm"   // not argon2id, argon2i or argon2d
	PHCVersion     PHCReason = "version"     // absent or not 19
	PHCParameter   PHCReason = "parameter"   // m, t and p are not as required
	PHCEncoding    PHCReason = "encoding"    // salt or hash badly encoded or too short
	PHCUnsupported PHCReason = "unsupported" // the keyid or data parameter
)

// PHCError reports a PHC string that cannot be used. It matches
// onecrypto.ErrFormat, or onecrypto.ErrUnsupported when the string asks for
// something this package does not have. It never quotes the input.
type PHCError struct{ Reason PHCReason }

// Error implements the error interface.
func (e *PHCError) Error() string { return "argon2: PHC string: " + string(e.Reason) }

// Is reports whether target is the category of the error.
func (e *PHCError) Is(target error) bool {
	switch e.Reason {
	case PHCAlgorithm, PHCVersion, PHCUnsupported:
		return target == errs.ErrUnsupported
	}
	return target == errs.ErrFormat
}

// ErrMismatch reports that a password is not the one a hash was made from. It
// matches onecrypto.ErrPassphrase.
var ErrMismatch = errs.New(errs.ErrPassphrase, "argon2: password does not match the hash")

var phcBase64 = base64.RawStdEncoding.Strict()

// Encode writes h as a PHC string. The secret of its parameters is not part of
// the string. It returns an error matching [ErrParams] for values the format or
// RFC 9106 does not allow.
func (h *PHC) Encode() (string, error) {
	p := h.Params
	switch {
	case p.Mode > D || p.Passes < 1 || p.Lanes < 1 || p.Lanes > 1<<24-1 || uint64(p.Memory) < 8*uint64(p.Lanes):
		return "", fmt.Errorf("%w: cost", ErrParams)
	case len(p.Data) != 0:
		return "", fmt.Errorf("%w: associated data has no place in a PHC string", ErrParams)
	case len(h.Salt) < minPHCSalt || len(h.Hash) < minPHCHash:
		return "", fmt.Errorf("%w: salt or hash too short", ErrParams)
	}
	s := fmt.Sprintf("$%s$v=%d$m=%d,t=%d,p=%d$%s$%s", p.Mode, Version, p.Memory, p.Passes, p.Lanes,
		phcBase64.EncodeToString(h.Salt), phcBase64.EncodeToString(h.Hash))
	if len(s) > maxPHCLen {
		return "", fmt.Errorf("%w: salt or hash too long", ErrParams)
	}
	return s, nil
}

// ParsePHC reads a PHC string of version 19 with the parameters m, t and p in
// that order. It checks them against RFC 9106 but not against any [Limits],
// which apply when the hash is computed. A string over 4096 bytes is refused
// as malformed. Every error is a [*PHCError].
func ParsePHC(s string) (*PHC, error) {
	if len(s) > maxPHCLen {
		return nil, &PHCError{PHCMalformed}
	}
	fail := func(r PHCReason) (*PHC, error) { return nil, &PHCError{r} }
	f := strings.Split(s, "$")
	if len(f) < 2 || f[0] != "" {
		return fail(PHCMalformed)
	}
	h := new(PHC)
	switch f[1] {
	case "argon2id":
		h.Params.Mode = ID
	case "argon2i":
		h.Params.Mode = I
	case "argon2d":
		h.Params.Mode = D
	default:
		return fail(PHCAlgorithm)
	}
	// A string without a version is one of version 0x10.
	if len(f) > 2 && f[2] != "v=19" {
		return fail(PHCVersion)
	}
	if len(f) != 6 {
		return fail(PHCMalformed)
	}
	params := strings.Split(f[3], ",")
	if len(params) > 3 {
		for _, p := range params[3:] {
			if strings.HasPrefix(p, "keyid=") || strings.HasPrefix(p, "data=") {
				return fail(PHCUnsupported)
			}
		}
	}
	if len(params) != 3 {
		return fail(PHCParameter)
	}
	for i, dst := range []*uint32{&h.Params.Memory, &h.Params.Passes, &h.Params.Lanes} {
		v, ok := strings.CutPrefix(params[i], [...]string{"m=", "t=", "p="}[i])
		// A decimal number without sign or leading zero.
		if !ok || v == "" || v[0] < '1' || v[0] > '9' {
			return fail(PHCParameter)
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return fail(PHCParameter)
		}
		*dst = uint32(n)
	}
	if p := h.Params; p.Lanes > 1<<24-1 || uint64(p.Memory) < 8*uint64(p.Lanes) {
		return fail(PHCParameter)
	}
	for i, dst := range []*[]byte{&h.Salt, &h.Hash} {
		// The decoder passes over line ends, which the format does not have.
		v := f[4+i]
		b, err := phcBase64.DecodeString(v)
		if err != nil || strings.ContainsAny(v, "\r\n") || len(b) < [...]int{minPHCSalt, minPHCHash}[i] {
			return fail(PHCEncoding)
		}
		*dst = b
	}
	return h, nil
}

// HashOptions sizes what [HashPassword] makes. A nil pointer, like the zero
// value, means a salt of 16 bytes and a hash of 32.
type HashOptions struct {
	SaltLength int
	HashLength int
}

// HashPassword hashes password with a fresh random salt and returns the PHC
// string, under the default limits. See [Limits.HashPassword].
func HashPassword(password []byte, p Params, opts *HashOptions) (string, error) {
	return Limits{}.HashPassword(password, p, opts)
}

// HashPassword hashes password with a fresh salt from crypto/rand and returns
// the PHC string. The cost in p has no default: RFC 9106 4 recommends Passes 1,
// Memory 2 GiB and Lanes 4, or where memory is scarce Passes 3, Memory 64 MiB
// and Lanes 4. A secret in p is used and not stored, and must be given to
// verify.
func (l Limits) HashPassword(password []byte, p Params, opts *HashOptions) (string, error) {
	var o HashOptions
	if opts != nil {
		o = *opts
	}
	saltLen, hashLen := o.SaltLength, o.HashLength
	if saltLen == 0 {
		saltLen = defaultSaltLen
	}
	if hashLen == 0 {
		hashLen = defaultHashLen
	}
	if saltLen < minPHCSalt || saltLen > maxPHCLen/2 {
		return "", fmt.Errorf("%w: salt length", ErrParams)
	}
	if len(p.Data) != 0 {
		return "", fmt.Errorf("%w: associated data has no place in a PHC string", ErrParams)
	}
	h := &PHC{Params: p, Salt: make([]byte, saltLen)}
	rand.Read(h.Salt)
	var err error
	if h.Hash, err = l.Key(password, h.Salt, p, hashLen); err != nil {
		return "", err
	}
	return h.Encode()
}

// Verify checks password against a PHC string. It returns [ErrMismatch] for a
// wrong password, and as [Limits.VerifyPHC] does otherwise.
func (l Limits) Verify(phc string, password []byte) error {
	h, err := ParsePHC(phc)
	if err != nil {
		return err
	}
	return l.VerifyPHC(h, password)
}

// VerifyPHC computes the hash of password with the parameters and salt of h and
// compares it in constant time, returning nil if they match and [ErrMismatch]
// if not. Parameters above a limit are a [*LimitError], found before anything
// is allocated: h may come from someone who wants the check to be expensive.
// A hash made with a secret needs it set in h.Params, as [ParsePHC] cannot
// know it.
func (l Limits) VerifyPHC(h *PHC, password []byte) error {
	sum, err := l.Key(password, h.Salt, h.Params, len(h.Hash))
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(sum, h.Hash) != 1 {
		return ErrMismatch
	}
	return nil
}

// Verify checks password against a PHC string under the default limits. It
// returns [ErrMismatch] for a wrong password.
func Verify(phc string, password []byte) error {
	return Limits{}.Verify(phc, password)
}
