// Package minisign signs and verifies files in the format of the minisign tool
// (https://jedisct1.github.io/minisign/): Ed25519 signatures with a key
// number and a signed trusted comment.
//
//	sig, err := minisign.Sign(message, key, nil)
//	// ...
//	v, err := minisign.Verify(message, sig, key.Public(), nil)
//	// v.TrustedComment is authentic.
//
// Signatures are made over the BLAKE2b-512 hash of the message ("prehashed").
// The older form over the message itself is verified only on request and never
// written. Package signify has the format of OpenBSD's signify.
//
// This library has not had an independent security audit.
package minisign

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto/internal/blake2b"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/scrypt"
)

const (
	untrustedPrefix = "untrusted comment: "
	trustedPrefix   = "trusted comment: "
	algLegacy       = "Ed"
	algPrehashed    = "ED"
	algScrypt       = "Sc"
	algNone         = "\x00\x00"
	algBlake2b      = "B2"

	maxComment = 8 << 10
	// A signature file holds two comments and two short base64 lines.
	maxFile = 2*maxComment + 1<<10

	secretSize = 158
	// The cost libsodium calls sensitive, which minisign writes: scrypt with
	// N = 2^20, r = 8, p = 1.
	opsLimit = 1 << 25
	memLimit = 1 << 30
)

func malformed(what string) error { return errs.New(errs.ErrFormat, "minisign: malformed "+what) }

// KeyID identifies a key pair. It is chosen at random and proves nothing.
type KeyID [8]byte

// String returns the number as minisign prints it.
func (id KeyID) String() string {
	b := id
	slices.Reverse(b[:])
	return strings.ToUpper(hex.EncodeToString(b[:]))
}

// PublicKey is a minisign public key.
type PublicKey struct {
	ID  KeyID
	Key ed25519.PublicKey
	// Comment is the untrusted comment of the key file.
	Comment string
}

// lines splits a small text file, dropping line endings and empty last lines.
func lines(data []byte) ([]string, error) {
	if len(data) > maxFile {
		return nil, errs.New(errs.ErrLimit, "minisign: file too large")
	}
	out := strings.Split(string(data), "\n")
	for i := range out {
		out[i] = strings.TrimSuffix(out[i], "\r")
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return out, nil
}

func decode(line string, size int) ([]byte, bool) {
	b, err := base64.StdEncoding.Strict().DecodeString(line)
	return b, err == nil && len(b) == size
}

// ParsePublicKey reads a public key file, or the base64 line of one alone.
func ParsePublicKey(data []byte) (*PublicKey, error) {
	l, err := lines(data)
	if err != nil {
		return nil, err
	}
	k := &PublicKey{}
	if len(l) == 2 {
		var ok bool
		if k.Comment, ok = strings.CutPrefix(l[0], untrustedPrefix); !ok {
			return nil, malformed("public key")
		}
		l = l[1:]
	}
	if len(l) != 1 {
		return nil, malformed("public key")
	}
	b, ok := decode(l[0], 2+8+32)
	if !ok || string(b[:2]) != algLegacy {
		return nil, malformed("public key")
	}
	k.ID, k.Key = KeyID(b[2:10]), ed25519.PublicKey(b[10:])
	return k, nil
}

// Marshal returns the public key file.
func (k *PublicKey) Marshal() []byte {
	comment := k.Comment
	if comment == "" {
		comment = "minisign public key " + k.ID.String()
	}
	b := append(append([]byte(algLegacy), k.ID[:]...), k.Key...)
	return []byte(untrustedPrefix + oneLine(comment) + "\n" + base64.StdEncoding.EncodeToString(b) + "\n")
}

func oneLine(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }

// PrivateKey is a key to sign with. The Signer may be any Ed25519
// crypto.Signer, such as one in a hardware token.
type PrivateKey struct {
	ID     KeyID
	Signer crypto.Signer
}

// String does not show the key, so that printing or logging does not leak it.
func (PrivateKey) String() string { return "minisign.PrivateKey" }

// GoString does the same for %#v.
func (v PrivateKey) GoString() string { return v.String() }

// GenerateKey makes a new key pair.
func GenerateKey() (*PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "minisign: Ed25519", err)
	}
	k := &PrivateKey{Signer: priv}
	rand.Read(k.ID[:])
	return k, nil
}

// Public returns the public key, or nil if the Signer's key is not an Ed25519
// key.
func (k *PrivateKey) Public() *PublicKey {
	if k.Signer == nil {
		return nil
	}
	pub, ok := k.Signer.Public().(ed25519.PublicKey)
	if !ok {
		return nil
	}
	return &PublicKey{ID: k.ID, Key: pub}
}

func checksum(id KeyID, secret []byte) []byte {
	h := blake2b.New(32, nil)
	h.Write([]byte(algLegacy))
	h.Write(id[:])
	h.Write(secret)
	return h.Sum(nil)
}

// scryptParams turns libsodium's two limits into scrypt parameters, as its
// crypto_pwhash_scryptsalsa208sha256 does.
func scryptParams(ops, mem uint64) (logN int, r, p uint64) {
	ops = max(ops, 32768)
	r = 8
	log2 := func(maxN uint64) int {
		n := 1
		for n < 63 && uint64(1)<<n <= maxN/2 {
			n++
		}
		return n
	}
	if ops < mem/32 {
		return log2(ops / (r * 4)), r, 1
	}
	logN = log2(mem / (r * 128))
	maxrp := min((ops/4)/(1<<logN), 0x3fffffff)
	return logN, r, maxrp / r
}

// stream is what the secret part of a key file is XORed with.
func stream(passphrase, salt []byte, ops, mem uint64, size int, limits policy.Limits) ([]byte, error) {
	limits = limits.WithDefaults()
	logN, r, p := scryptParams(ops, mem)
	over := errs.New(errs.ErrLimit, "minisign: the key asks for more scrypt work than the limit")
	if logN > 40 || p == 0 || p > 1<<20 {
		return nil, over
	}
	n := uint64(1) << logN
	if n > uint64(limits.MaxKDFMemory)/(128*r) || n > uint64(limits.MaxScryptWork)/(r*p) {
		return nil, over
	}
	l := scrypt.Limits{MaxMemory: uint32(min(uint64(limits.MaxKDFMemory)/1024+1024, 1<<31)), MaxWork: uint64(limits.MaxScryptWork)}
	return l.Key(passphrase, salt, scrypt.Params{N: int(n), R: int(r), P: int(p)}, size)
}

// ParseOptions bounds the key derivation of a protected key file. A nil
// *ParseOptions means the default limits.
type ParseOptions struct {
	Limits policy.Limits
}

var errPassphrase = errs.New(errs.ErrPassphrase, "minisign: wrong or missing passphrase, or an altered key file")

// ParsePrivateKey reads a secret key file. The passphrase is used only if the
// file is protected; nil means there is none. A wrong passphrase and an altered
// protected file give the same error, matching onecrypto.ErrPassphrase.
func ParsePrivateKey(data, passphrase []byte, opts *ParseOptions) (*PrivateKey, error) {
	l, err := lines(data)
	if err != nil {
		return nil, err
	}
	if len(l) != 2 || !strings.HasPrefix(l[0], untrustedPrefix) {
		return nil, malformed("secret key")
	}
	b, ok := decode(l[1], secretSize)
	if !ok {
		return nil, malformed("secret key")
	}
	defer clear(b)
	if string(b[:2]) != algLegacy || string(b[4:6]) != algBlake2b {
		return nil, errs.New(errs.ErrUnsupported, "minisign: unknown secret key algorithm")
	}
	salt := b[6:38]
	ops, mem := binary.LittleEndian.Uint64(b[38:]), binary.LittleEndian.Uint64(b[46:])
	body := b[54:]
	protected := false
	switch string(b[2:4]) {
	case algNone:
	case algScrypt:
		protected = true
		if len(passphrase) == 0 {
			return nil, errPassphrase
		}
		var limits policy.Limits
		if opts != nil {
			limits = opts.Limits
		}
		mask, err := stream(passphrase, salt, ops, mem, len(body), limits)
		if err != nil {
			return nil, err
		}
		subtle.XORBytes(body, body, mask)
		clear(mask)
	default:
		return nil, errs.New(errs.ErrUnsupported, "minisign: unknown key derivation")
	}
	id, secret, sum := KeyID(body[:8]), body[8:72], body[72:]
	// minisign leaves the checksum of an unprotected key zero.
	good := subtle.ConstantTimeCompare(sum, checksum(id, secret))
	if !protected {
		good |= subtle.ConstantTimeCompare(sum, make([]byte, len(sum)))
	}
	priv := ed25519.NewKeyFromSeed(secret[:32])
	good &= subtle.ConstantTimeCompare(priv, secret)
	if good != 1 {
		if protected {
			return nil, errPassphrase
		}
		return nil, errs.New(errs.ErrTampered, "minisign: altered secret key file")
	}
	return &PrivateKey{ID: id, Signer: priv}, nil
}

// Marshal returns the secret key file, protected by the passphrase, or in the
// clear when the passphrase is nil. An empty passphrase is refused. Protecting
// and opening a key takes 1 GiB of memory, as minisign does. The key must be an
// ed25519.PrivateKey.
func (k *PrivateKey) Marshal(passphrase []byte) ([]byte, error) {
	priv, ok := k.Signer.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, errs.New(errs.ErrUnsupported, "minisign: only a key held in memory can be written")
	}
	if passphrase != nil && len(passphrase) == 0 {
		return nil, errs.New(errs.ErrPassphrase, "minisign: empty passphrase")
	}
	b := make([]byte, secretSize)
	defer clear(b)
	copy(b, algLegacy)
	copy(b[4:], algBlake2b)
	body := b[54:]
	copy(body, k.ID[:])
	copy(body[8:], priv)
	comment := "minisign secret key"
	if passphrase != nil {
		comment = "minisign encrypted secret key"
		copy(b[2:], algScrypt)
		copy(body[72:], checksum(k.ID, priv))
		salt := b[6:38]
		rand.Read(salt)
		binary.LittleEndian.PutUint64(b[38:], opsLimit)
		binary.LittleEndian.PutUint64(b[46:], memLimit)
		mask, err := stream(passphrase, salt, opsLimit, memLimit, len(body), policy.Limits{})
		if err != nil {
			return nil, err
		}
		subtle.XORBytes(body, body, mask)
		clear(mask)
	}
	return []byte(untrustedPrefix + comment + "\n" + base64.StdEncoding.EncodeToString(b) + "\n"), nil
}

// Signature is a parsed signature file. Parsing verifies nothing, so both
// comments are only what the file says; Verify returns the trusted comment once
// it has been proven.
type Signature struct {
	ID        KeyID
	Prehashed bool
	// Signature is over the message or its hash, and GlobalSignature over
	// Signature and the trusted comment.
	Signature, GlobalSignature []byte
	UntrustedComment           string
	UnverifiedTrustedComment   string
}

// ParseSignature reads a signature file.
func ParseSignature(data []byte) (*Signature, error) {
	l, err := lines(data)
	if err != nil {
		return nil, err
	}
	if len(l) != 4 {
		return nil, malformed("signature file")
	}
	untrusted, ok1 := strings.CutPrefix(l[0], untrustedPrefix)
	trusted, ok2 := strings.CutPrefix(l[2], trustedPrefix)
	sig, ok3 := decode(l[1], 2+8+64)
	global, ok4 := decode(l[3], 64)
	if !ok1 || !ok2 || !ok3 || !ok4 || len(trusted) > maxComment {
		return nil, malformed("signature file")
	}
	s := &Signature{
		ID: KeyID(sig[2:10]), Signature: sig[10:], GlobalSignature: global,
		UntrustedComment: untrusted, UnverifiedTrustedComment: trusted,
	}
	switch string(sig[:2]) {
	case algPrehashed:
		s.Prehashed = true
	case algLegacy:
	default:
		return nil, errs.New(errs.ErrUnsupported, "minisign: unknown signature algorithm")
	}
	return s, nil
}

func prehash(message io.Reader) ([]byte, error) {
	h := blake2b.New(64, nil)
	if _, err := io.Copy(h, message); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// SignOptions holds the comments of a signature. A nil *SignOptions is the zero
// value.
type SignOptions struct {
	// TrustedComment is signed with the signature. It is one line of UTF-8, at
	// most 8 KiB.
	TrustedComment string
	// UntrustedComment is not protected. Empty means a default.
	UntrustedComment string
}

// Sign returns the signature file of message.
func Sign(message io.Reader, key *PrivateKey, opts *SignOptions) ([]byte, error) {
	if opts == nil {
		opts = &SignOptions{}
	}
	trusted, untrusted := opts.TrustedComment, opts.UntrustedComment
	if untrusted == "" {
		untrusted = "signature from minisign secret key"
	}
	if len(trusted) > maxComment || len(untrusted) > maxComment || !utf8.ValidString(trusted) ||
		strings.ContainsAny(trusted+untrusted, "\r\n") {
		return nil, malformed("comment")
	}
	if key == nil || key.Public() == nil {
		return nil, errs.New(errs.ErrWrongKey, "minisign: an Ed25519 key is needed")
	}
	sum, err := prehash(message)
	if err != nil {
		return nil, err
	}
	sig, err := key.Signer.Sign(rand.Reader, sum, crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	global, err := key.Signer.Sign(rand.Reader, append(sig[:len(sig):len(sig)], trusted...), crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	b := append(append([]byte(algPrehashed), key.ID[:]...), sig...)
	enc := base64.StdEncoding
	return []byte(untrustedPrefix + untrusted + "\n" + enc.EncodeToString(b) + "\n" +
		trustedPrefix + trusted + "\n" + enc.EncodeToString(global) + "\n"), nil
}

// VerifyOptions controls Verify. A nil *VerifyOptions is the zero value.
type VerifyOptions struct {
	// AllowLegacy accepts signatures over the message itself, which old
	// versions of minisign wrote. Such a message is held in memory, up to
	// MaxContentSize of Limits.
	//
	// The format does not separate the two forms: with this set, a signature of
	// a file also passes, relabelled, as a signature of the 64 bytes of its
	// hash. Set it only for files known to be signed the old way.
	AllowLegacy bool
	Limits      policy.Limits
}

// Verification describes a signature that verified.
type Verification struct {
	// TrustedComment is authentic: the signer wrote it for this signature.
	TrustedComment string
	// Prehashed is false for a signature of the older form.
	Prehashed bool
}

// Verify checks the signature file of message against key. A signature of
// another key gives an error matching onecrypto.ErrWrongKey, an altered
// message, signature or trusted comment one matching onecrypto.ErrTampered, and
// a legacy signature that was not allowed one matching onecrypto.ErrPolicy.
func Verify(message io.Reader, signature []byte, key *PublicKey, opts *VerifyOptions) (*Verification, error) {
	if opts == nil {
		opts = &VerifyOptions{}
	}
	s, err := ParseSignature(signature)
	if err != nil {
		return nil, err
	}
	if key == nil || len(key.Key) != ed25519.PublicKeySize || s.ID != key.ID {
		return nil, errs.New(errs.ErrWrongKey, "minisign: the signature was made with another key")
	}
	var signed []byte
	switch {
	case s.Prehashed:
		signed, err = prehash(message)
	case !opts.AllowLegacy:
		return nil, errs.New(errs.ErrPolicy, "minisign: legacy signature not allowed")
	default:
		// One less than the largest int64, so that limit+1 does not wrap.
		limit := min(opts.Limits.WithDefaults().MaxContentSize, math.MaxInt64-1)
		signed, err = io.ReadAll(io.LimitReader(message, limit+1))
		if err == nil && int64(len(signed)) > limit {
			err = errs.New(errs.ErrLimit, "minisign: message too large for a legacy signature")
		}
	}
	if err != nil {
		return nil, err
	}
	global := append(s.Signature[:len(s.Signature):len(s.Signature)], s.UnverifiedTrustedComment...)
	if !ed25519.Verify(key.Key, signed, s.Signature) || !ed25519.Verify(key.Key, global, s.GlobalSignature) {
		return nil, errs.New(errs.ErrTampered, "minisign: the signature does not verify")
	}
	return &Verification{TrustedComment: s.UnverifiedTrustedComment, Prehashed: s.Prehashed}, nil
}
