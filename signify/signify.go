// Package signify reads and writes the keys and signatures of OpenBSD's signify
// tool: Ed25519 signatures, detached or embedded before the message.
//
//	sig, err := signify.Sign(message, key, "")
//	// ...
//	err = signify.Verify(sig, message, key.Public())
//
// The comment line of every signify file is unprotected, and nothing here treats
// it as more than that. The whole message is held in memory, because signify
// signs it directly and not its hash.
//
// This library has not had an independent security audit.
package signify

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"math"
	"strings"

	"recursiveai.org/go/onecrypto/bcryptpbkdf"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

const (
	commentPrefix = "untrusted comment: "
	pkAlg         = "Ed"
	kdfAlg        = "BK"
	maxHeader     = 4 << 10
	// DefaultRounds is the bcrypt round count of protected keys.
	DefaultRounds = 42
	publicSize    = 2 + 8 + 32
	secretSize    = 2 + 2 + 4 + 16 + 8 + 8 + 64
	signatureSize = 2 + 8 + 64
)

func malformed(what string) error { return errs.New(errs.ErrFormat, "signify: malformed "+what) }

// KeyNumber identifies a key pair. It is chosen at random and proves nothing.
type KeyNumber [8]byte

// PublicKey is a signify public key.
type PublicKey struct {
	Number  KeyNumber
	Key     ed25519.PublicKey
	Comment string
}

// PrivateKey is a key to sign with. Key may be any Ed25519
// crypto.Signer, such as one in a hardware token.
type PrivateKey struct {
	Number KeyNumber
	Key    crypto.Signer
}

// String does not show the key, so that printing or logging does not leak it.
func (PrivateKey) String() string { return "signify.PrivateKey" }

// GoString does the same for %#v.
func (v PrivateKey) GoString() string { return v.String() }

// split reads the comment line and the base64 line of a signify file and
// returns what follows them.
func split(data []byte, size int, what string) (comment string, blob, rest []byte, err error) {
	bad := malformed(what)
	line := func() (string, bool) {
		i := bytes.IndexByte(data[:min(len(data), maxHeader)], '\n')
		if i < 0 {
			return "", false
		}
		s := string(data[:i])
		data = data[i+1:]
		return s, true
	}
	first, ok1 := line()
	second, ok2 := line()
	comment, ok3 := strings.CutPrefix(first, commentPrefix)
	if !ok1 || !ok2 || !ok3 {
		return "", nil, nil, bad
	}
	blob, err = base64.StdEncoding.Strict().DecodeString(second)
	if err != nil || len(blob) != size {
		return "", nil, nil, bad
	}
	if string(blob[:2]) != pkAlg {
		return "", nil, nil, errs.New(errs.ErrUnsupported, "signify: unknown algorithm")
	}
	return comment, blob, data, nil
}

// file is split for a file that ends after its two lines.
func file(data []byte, size int, what string) (string, []byte, error) {
	comment, blob, rest, err := split(data, size, what)
	if err == nil && len(rest) != 0 {
		err = malformed(what)
	}
	return comment, blob, err
}

func format(comment string, blob []byte) []byte {
	comment = strings.NewReplacer("\r", " ", "\n", " ").Replace(comment)
	if len(comment) > 1024 {
		comment = comment[:1024]
	}
	return []byte(commentPrefix + comment + "\n" + base64.StdEncoding.EncodeToString(blob) + "\n")
}

// ParsePublicKey reads a public key file.
func ParsePublicKey(data []byte) (*PublicKey, error) {
	comment, b, err := file(data, publicSize, "public key")
	if err != nil {
		return nil, err
	}
	return &PublicKey{Number: KeyNumber(b[2:10]), Key: ed25519.PublicKey(b[10:]), Comment: comment}, nil
}

// Marshal returns the public key file.
func (k *PublicKey) Marshal() []byte {
	comment := k.Comment
	if comment == "" {
		comment = "signify public key"
	}
	return format(comment, append(append([]byte(pkAlg), k.Number[:]...), k.Key...))
}

// GenerateKey makes a new key pair.
func GenerateKey() (*PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "signify: Ed25519", err)
	}
	k := &PrivateKey{Key: priv}
	rand.Read(k.Number[:])
	return k, nil
}

// Public returns the public key, or nil if Key is not an Ed25519
// key.
func (k *PrivateKey) Public() *PublicKey {
	if k.Key == nil {
		return nil
	}
	pub, ok := k.Key.Public().(ed25519.PublicKey)
	if !ok {
		return nil
	}
	return &PublicKey{Number: k.Number, Key: pub}
}

// mask is what the secret key of a protected file is XORed with.
func mask(passphrase, salt []byte, rounds uint32, limits policy.Limits) ([]byte, error) {
	maxRounds := uint32(min(limits.WithDefaults().MaxBcryptRounds, math.MaxInt32))
	return bcryptpbkdf.Limits{MaxRounds: maxRounds}.Key(passphrase, salt, rounds, ed25519.PrivateKeySize)
}

var errPassphrase = errs.New(errs.ErrPassphrase, "signify: wrong or missing passphrase, or an altered key file")

// ParsePrivateKey reads a secret key file. The passphrase is used only if the
// file is protected; nil means there is none. A wrong passphrase and an altered
// protected file give the same error, matching onecrypto.ErrPassphrase. More
// rounds of bcrypt than limits.MaxBcryptRounds, by default 4096, give one
// matching onecrypto.ErrLimit.
//
// The derivation, bcrypt-pbkdf, is not constant time.
func ParsePrivateKey(data, passphrase []byte, limits policy.Limits) (*PrivateKey, error) {
	_, b, err := file(data, secretSize, "secret key")
	if err != nil {
		return nil, err
	}
	defer clear(b)
	if string(b[2:4]) != kdfAlg {
		return nil, errs.New(errs.ErrUnsupported, "signify: unknown key derivation")
	}
	rounds := binary.BigEndian.Uint32(b[4:])
	salt, sum, number, secret := b[8:24], b[24:32], KeyNumber(b[32:40]), b[40:]
	if rounds != 0 {
		if len(passphrase) == 0 {
			return nil, errPassphrase
		}
		m, err := mask(passphrase, salt, rounds, limits)
		if err != nil {
			return nil, err
		}
		subtle.XORBytes(secret, secret, m)
		clear(m)
	}
	h := sha512.Sum512(secret)
	priv := ed25519.NewKeyFromSeed(secret[:32])
	if subtle.ConstantTimeCompare(h[:8], sum)&subtle.ConstantTimeCompare(priv, secret) != 1 {
		if rounds != 0 {
			return nil, errPassphrase
		}
		return nil, errs.New(errs.ErrTampered, "signify: altered secret key file")
	}
	return &PrivateKey{Number: number, Key: priv}, nil
}

// Marshal returns the secret key file. A nil passphrase writes the key in the
// clear and an empty one is refused. Zero rounds means DefaultRounds. The key
// must be an ed25519.PrivateKey.
func (k *PrivateKey) Marshal(passphrase []byte, rounds int) ([]byte, error) {
	priv, ok := k.Key.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, errs.New(errs.ErrUnsupported, "signify: only a key held in memory can be written")
	}
	if passphrase != nil && len(passphrase) == 0 {
		return nil, errs.New(errs.ErrPassphrase, "signify: empty passphrase")
	}
	b := make([]byte, secretSize)
	defer clear(b)
	copy(b, pkAlg+kdfAlg)
	salt, secret := b[8:24], b[40:]
	rand.Read(salt)
	h := sha512.Sum512(priv)
	copy(b[24:], h[:8])
	copy(b[32:], k.Number[:])
	copy(secret, priv)
	if passphrase != nil {
		if rounds == 0 {
			rounds = DefaultRounds
		}
		if rounds < 0 || rounds > bcryptpbkdf.DefaultMaxRounds {
			return nil, errs.New(errs.ErrLimit, "signify: round count out of range")
		}
		binary.BigEndian.PutUint32(b[4:], uint32(rounds))
		m, err := mask(passphrase, salt, uint32(rounds), policy.Limits{})
		if err != nil {
			return nil, err
		}
		subtle.XORBytes(secret, secret, m)
		clear(m)
	}
	return format("signify secret key", b), nil
}

// Signature is a parsed signature.
type Signature struct {
	Number    KeyNumber
	Signature []byte
	// Comment is not protected.
	Comment string
}

func newSignature(comment string, b []byte) *Signature {
	return &Signature{Number: KeyNumber(b[2:10]), Signature: b[10:], Comment: comment}
}

// ParseSignature reads a detached signature file.
func ParseSignature(data []byte) (*Signature, error) {
	comment, b, err := file(data, signatureSize, "signature")
	if err != nil {
		return nil, err
	}
	return newSignature(comment, b), nil
}

// Sign returns the detached signature file of message. An empty comment means
// a default.
func Sign(message []byte, key *PrivateKey, comment string) ([]byte, error) {
	if key == nil || key.Public() == nil {
		return nil, errs.New(errs.ErrWrongKey, "signify: an Ed25519 key is needed")
	}
	sig, err := key.Key.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	if comment == "" {
		comment = "signature from signify secret key"
	}
	return format(comment, append(append([]byte(pkAlg), key.Number[:]...), sig...)), nil
}

// SignEmbedded returns the signature file followed by the message.
func SignEmbedded(message []byte, key *PrivateKey, comment string) ([]byte, error) {
	sig, err := Sign(message, key, comment)
	if err != nil {
		return nil, err
	}
	return append(sig, message...), nil
}

func verify(message []byte, s *Signature, key *PublicKey) error {
	if key == nil || len(key.Key) != ed25519.PublicKeySize || s.Number != key.Number {
		return errs.New(errs.ErrWrongKey, "signify: the signature was made with another key")
	}
	if !ed25519.Verify(key.Key, message, s.Signature) {
		return errs.New(errs.ErrTampered, "signify: the signature does not verify")
	}
	return nil
}

// Verify checks the detached signature file signature of message against key. A signature
// of another key gives an error matching onecrypto.ErrWrongKey and an altered
// message or signature one matching onecrypto.ErrTampered.
func Verify(signature, message []byte, key *PublicKey) error {
	s, err := ParseSignature(signature)
	if err != nil {
		return err
	}
	return verify(message, s, key)
}

// VerifyEmbedded checks a signature file that carries its message and returns
// the message, only if the signature holds. The result shares memory with
// signed.
func VerifyEmbedded(signed []byte, key *PublicKey) ([]byte, error) {
	comment, b, message, err := split(signed, signatureSize, "signature")
	if err != nil {
		return nil, err
	}
	if err := verify(message, newSignature(comment, b), key); err != nil {
		return nil, err
	}
	return message, nil
}
