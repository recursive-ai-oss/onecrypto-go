package mldsa

import (
	"crypto"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"io"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// PreHash names the hash of HashML-DSA (FIPS 204 section 5.4). The zero value
// means the message is signed itself, which is the form to use unless a
// protocol asks for the other.
type PreHash uint8

// The pre-hash functions. PreHashSHAKE128 has a 32-byte and PreHashSHAKE256 a 64-byte digest.
// FIPS 204 asks for a hash at least as strong as the parameter set; this is not
// enforced, so that existing signatures can be verified.
const (
	Pure PreHash = iota
	PreHashSHA224
	PreHashSHA256
	PreHashSHA384
	PreHashSHA512
	PreHashSHA512_224
	PreHashSHA512_256
	PreHashSHA3_224
	PreHashSHA3_256
	PreHashSHA3_384
	PreHashSHA3_512
	PreHashSHAKE128
	PreHashSHAKE256
)

// preHashes holds, by PreHash, the name, digest size and the last byte of the
// object identifier under 2.16.840.1.101.3.4.2.
var preHashes = [...]struct {
	name string
	size int
	oid  byte
}{
	PreHashSHA224: {"SHA2-224", 28, 4}, PreHashSHA256: {"SHA2-256", 32, 1}, PreHashSHA384: {"SHA2-384", 48, 2},
	PreHashSHA512: {"SHA2-512", 64, 3}, PreHashSHA512_224: {"SHA2-512/224", 28, 5}, PreHashSHA512_256: {"SHA2-512/256", 32, 6},
	PreHashSHA3_224: {"SHA3-224", 28, 7}, PreHashSHA3_256: {"SHA3-256", 32, 8}, PreHashSHA3_384: {"SHA3-384", 48, 9},
	PreHashSHA3_512: {"SHA3-512", 64, 10}, PreHashSHAKE128: {"SHAKE-128", 32, 11}, PreHashSHAKE256: {"SHAKE-256", 64, 12},
}

func (h PreHash) valid() bool { return h >= PreHashSHA224 && h <= PreHashSHAKE256 }

// String returns the name of the hash, such as "SHA2-256" or "SHAKE-128".
func (h PreHash) String() string {
	if !h.valid() {
		return "PreHash(" + strconv.Itoa(int(h)) + ")"
	}
	return preHashes[h].name
}

// Size is the length of the digest, or 0 for a value that names no hash.
func (h PreHash) Size() int {
	if !h.valid() {
		return 0
	}
	return preHashes[h].size
}

// Digest hashes message, giving what [Options.PreHash] expects to be signed or
// verified. It returns nil for a value that names no hash.
func (h PreHash) Digest(message []byte) []byte {
	switch h {
	case PreHashSHA224:
		s := sha256.Sum224(message)
		return s[:]
	case PreHashSHA256:
		s := sha256.Sum256(message)
		return s[:]
	case PreHashSHA384:
		s := sha512.Sum384(message)
		return s[:]
	case PreHashSHA512:
		s := sha512.Sum512(message)
		return s[:]
	case PreHashSHA512_224:
		s := sha512.Sum512_224(message)
		return s[:]
	case PreHashSHA512_256:
		s := sha512.Sum512_256(message)
		return s[:]
	case PreHashSHA3_224:
		s := sha3.Sum224(message)
		return s[:]
	case PreHashSHA3_256:
		s := sha3.Sum256(message)
		return s[:]
	case PreHashSHA3_384:
		s := sha3.Sum384(message)
		return s[:]
	case PreHashSHA3_512:
		s := sha3.Sum512(message)
		return s[:]
	case PreHashSHAKE128:
		return sha3.SumSHAKE128(message, 32)
	case PreHashSHAKE256:
		return sha3.SumSHAKE256(message, 64)
	}
	return nil
}

// Options selects a variant of ML-DSA for signing and verifying. The zero
// value, like a nil *Options, is pure ML-DSA with an empty context, hedged.
type Options struct {
	// Context separates the signatures of one protocol from another's. It is
	// at most MaxContextSize bytes.
	Context string
	// PreHash selects HashML-DSA. The message is then its digest by that hash,
	// of PreHash.Size() bytes, not the message itself.
	PreHash PreHash
	// Mu means the message is the 64-byte mu of FIPS 204, computed elsewhere
	// (see [PublicKey.Mu]). Context and PreHash must then be unset: they are
	// part of mu.
	Mu bool
	// Deterministic signs without fresh randomness, so that one message always
	// gives one signature. The hedged default resists fault attacks and side
	// channels better. Verification ignores it.
	Deterministic bool
	// Rand, if set, supplies the 32 random bytes of a hedged signature instead
	// of crypto/rand. It exists for tests only. Verification ignores it.
	Rand io.Reader
}

// HashFunc returns zero: the message is never digested with a crypto.Hash.
func (*Options) HashFunc() crypto.Hash { return 0 }

// Mu computes mu, the representative of message under this key, for signing
// or verifying elsewhere with Options.Mu. message and opts are as for signing:
// a digest if opts.PreHash is set. A nil opts is the zero value.
func (pk *PublicKey) Mu(message []byte, opts *Options) ([]byte, error) {
	var o Options
	if opts != nil {
		o = *opts
	}
	if o.Mu {
		return nil, errs.New(errs.ErrFormat, "mldsa: Options.Mu has no meaning here")
	}
	return pk.mu(message, &o)
}

// mu formats the message as in Algorithms 2 to 5 and hashes it with tr.
func (pk *PublicKey) mu(message []byte, o *Options) ([]byte, error) {
	if o.Mu {
		if o.Context != "" || o.PreHash != 0 || len(message) != MuSize {
			return nil, errs.New(errs.ErrFormat, "mldsa: mu is 64 bytes and takes no context or pre-hash")
		}
		return message, nil
	}
	if len(o.Context) > MaxContextSize {
		return nil, errs.New(errs.ErrFormat, "mldsa: context too long")
	}
	x := sha3.NewSHAKE256()
	x.Write(pk.tr[:])
	if o.PreHash == 0 {
		x.Write([]byte{0, byte(len(o.Context))})
		x.Write([]byte(o.Context))
	} else {
		if !o.PreHash.valid() {
			return nil, errs.New(errs.ErrUnsupported, "mldsa: unknown pre-hash")
		}
		if len(message) != o.PreHash.Size() {
			return nil, errs.New(errs.ErrFormat, "mldsa: wrong digest length for "+o.PreHash.String())
		}
		x.Write([]byte{1, byte(len(o.Context))})
		x.Write([]byte(o.Context))
		x.Write([]byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, preHashes[o.PreHash].oid})
	}
	x.Write(message)
	mu := make([]byte, MuSize)
	x.Read(mu)
	return mu, nil
}
