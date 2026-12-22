package policy

import (
	"strings"

	"recursiveai.org/go/onecrypto/composite"
)

// Role is what an algorithm does where it is found.
type Role uint8

// The roles.
const (
	RoleUnknown Role = iota
	RoleSignature
	RoleKeyEstablishment
	RolePublicKeyEncryption
	// RoleKey is a key pair whose use is not known.
	RoleKey
	RoleHash
	RoleCipher
)

// Class says how an algorithm stands against a large quantum computer and
// against attacks known today.
type Class uint8

// The classes. The zero value is ClassUnknown.
const (
	ClassUnknown Class = iota
	// Weak is broken or too small today.
	Weak
	// QuantumVulnerable is sound today and falls to Shor's algorithm.
	QuantumVulnerable
	// Hybrid joins a post-quantum and a classical algorithm.
	Hybrid
	PostQuantum
	// SymmetricOK is a symmetric algorithm or hash of adequate size.
	SymmetricOK
)

// String returns "unknown", "weak", "quantum-vulnerable", "hybrid",
// "post-quantum" or "symmetric-ok".
func (c Class) String() string {
	switch c {
	case Weak:
		return "weak"
	case QuantumVulnerable:
		return "quantum-vulnerable"
	case Hybrid:
		return "hybrid"
	case PostQuantum:
		return "post-quantum"
	case SymmetricOK:
		return "symmetric-ok"
	}
	return "unknown"
}

// AlgorithmInfo describes an algorithm found in data. Name is required; the
// rest is used when set.
type AlgorithmInfo struct {
	Name string
	Role Role
	OID  string
	// Bits is the size of the modulus, curve order or symmetric key.
	Bits int
	// Curve is the name of an elliptic curve.
	Curve string
}

// Classify places an algorithm in a class (NIST IR 8547). It goes by names
// and object identifiers, so it also covers algorithms this module cannot
// use; a name it does not know is ClassUnknown.
func Classify(a AlgorithmInfo) Class {
	for _, c := range composite.SignatureAlgorithms() {
		if a.Name == c.String() || a.OID == c.OID().String() {
			return Hybrid
		}
	}
	for _, c := range composite.KEMAlgorithms() {
		if a.Name == c.String() || a.OID == c.OID().String() {
			return Hybrid
		}
	}
	n := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return -1
	}, a.Name)
	has := func(prefixes ...string) bool {
		for _, p := range prefixes {
			if strings.HasPrefix(n, p) {
				return true
			}
		}
		return false
	}
	switch {
	case has("x25519mlkem", "x448mlkem", "secp256r1mlkem", "secp384r1mlkem", "mlkem768x25519", "mlkem1024x448"):
		return Hybrid
	case has("mlkem", "mldsa", "slhdsa", "lms", "hss", "xmss"):
		return PostQuantum
	case has("md2", "md4", "md5", "sha1", "des", "3des", "tripledes", "tdea", "rc2", "rc4", "cast5", "cast128", "idea", "blowfish", "ripemd"):
		return Weak
	case has("rsa", "dsa", "dh", "elgamal"):
		if a.Bits > 0 && a.Bits < 2048 {
			return Weak
		}
		return QuantumVulnerable
	case has("ecdsa", "ecdh", "ec", "ed25519", "ed448", "eddsa", "x25519", "x448", "cv25519", "brainpool", "nistp", "p192", "p224", "p256", "p384", "p521", "secp"):
		if a.Bits > 0 && a.Bits < 224 || has("p192") {
			return Weak
		}
		return QuantumVulnerable
	case has("aes", "chacha", "camellia", "twofish", "sha2", "sha3", "sha5", "shake", "hmac", "pbkdf2", "hkdf", "argon2", "scrypt", "bcrypt", "poly1305"):
		if a.Role == RoleCipher && a.Bits > 0 && a.Bits < 128 {
			return Weak
		}
		return SymmetricOK
	}
	return ClassUnknown
}
