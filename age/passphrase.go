package age

import (
	"crypto/rand"
	"strconv"

	"recursiveai.org/go/onecrypto/chacha20poly1305"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/scrypt"
)

const (
	scryptType = "scrypt"
	scryptSalt = "age-encryption.org/v1/scrypt"
	// DefaultWorkFactor is the base-2 logarithm of the scrypt cost of new
	// files: 256 MiB of memory.
	DefaultWorkFactor = 18
	// DefaultMaxWorkFactor is the highest cost a file may ask of a reader that
	// sets none: 1 GiB of memory.
	DefaultMaxWorkFactor = 20
	// The highest cost this package reads or writes: 4 GiB.
	workFactorCeiling = 22
)

// Passphrase encrypts to a passphrase and decrypts with it. It is both a
// Recipient, which must be the only one of a file, and an Identity.
//
// The key derivation is scrypt, which is not constant time: the memory it reads
// depends on the passphrase.
type Passphrase struct {
	Secret []byte `json:"-"`
	// WorkFactor is the base-2 logarithm of the cost of files written. Zero
	// means DefaultWorkFactor.
	WorkFactor int
	// MaxWorkFactor is the highest cost accepted from a file, since whoever
	// wrote it chose how much memory and time opening it takes. Zero means
	// DefaultMaxWorkFactor. Each step doubles both; 20 is 1 GiB, and nothing
	// above 22 is accepted.
	MaxWorkFactor int
}

// String does not show the passphrase.
func (p Passphrase) String() string { return "age.Passphrase" }

// GoString does not show the passphrase.
func (p Passphrase) GoString() string { return p.String() }

func (p *Passphrase) key(salt []byte, logN int) ([]byte, error) {
	// The work factor has been bounded by the caller, so the limits follow it:
	// scrypt with r = 8 takes N KiB and does 8N units of work.
	limits := scrypt.Limits{MaxMemory: 1<<logN + 1<<10, MaxWork: 8 << logN}
	return limits.Key(p.Secret, append([]byte(scryptSalt), salt...), scrypt.Params{N: 1 << logN, R: 8, P: 1}, 32)
}

// Wrap implements Recipient.
func (p *Passphrase) Wrap(fileKey []byte) ([]*Stanza, error) {
	logN := p.WorkFactor
	if logN == 0 {
		logN = DefaultWorkFactor
	}
	if len(p.Secret) == 0 {
		return nil, errs.New(errs.ErrPassphrase, "age: empty passphrase")
	}
	if logN < 1 || logN > workFactorCeiling {
		return nil, errs.New(errs.ErrLimit, "age: work factor out of range")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := p.key(salt, logN)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	body, err := wrapKey(key, fileKey)
	if err != nil {
		return nil, err
	}
	return []*Stanza{{Type: scryptType, Args: []string{b64.EncodeToString(salt), strconv.Itoa(logN)}, Body: body}}, nil
}

var errPassphrase = errs.New(errs.ErrPassphrase, "age: wrong passphrase")

func decimal(s string) bool {
	if s == "" || s[0] == '0' {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Unwrap implements Identity. A wrong passphrase gives an error matching
// onecrypto.ErrPassphrase, not ErrNoMatch.
func (p *Passphrase) Unwrap(stanzas []*Stanza) ([]byte, error) {
	for _, s := range stanzas {
		if s.Type != scryptType {
			continue
		}
		if len(stanzas) != 1 || len(s.Args) != 2 || len(s.Body) != FileKeySize+chacha20poly1305.Overhead {
			return nil, malformed("scrypt stanza")
		}
		salt, ok := decodeBase64(s.Args[0])
		if !ok || len(salt) != 16 || !decimal(s.Args[1]) {
			return nil, malformed("scrypt stanza")
		}
		limit := p.MaxWorkFactor
		if limit == 0 {
			limit = DefaultMaxWorkFactor
		}
		logN, err := strconv.Atoi(s.Args[1])
		if err != nil {
			return nil, malformed("scrypt stanza")
		}
		if logN > min(limit, workFactorCeiling) {
			return nil, errs.New(errs.ErrLimit, "age: the file asks for more work than the limit")
		}
		key, err := p.key(salt, logN)
		if err != nil {
			return nil, err
		}
		defer clear(key)
		if fileKey, ok := unwrapKey(key, s.Body); ok {
			return fileKey, nil
		}
		return nil, errPassphrase
	}
	return nil, ErrNoMatch
}
