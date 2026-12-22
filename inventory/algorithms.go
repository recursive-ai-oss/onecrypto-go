package inventory

import (
	"crypto"
	"encoding/asn1"
	"fmt"

	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/internal/pqkey"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

type named struct {
	name string
	role policy.Role
	bits int
	// hash of a signature algorithm, if the identifier names it.
	hash string
}

const (
	sig = policy.RoleSignature
	kex = policy.RoleKeyEstablishment
	pke = policy.RolePublicKeyEncryption
	hsh = policy.RoleHash
	cip = policy.RoleCipher
)

// oids names the algorithms an inventory meets.
var oids = map[string]named{
	// Public-key algorithms and signatures (RFC 8017, 5758, 8410, 3279).
	"1.2.840.113549.1.1.1": {name: "RSA", role: policy.RoleKey}, "1.2.840.113549.1.1.7": {name: "RSA-OAEP", role: pke},
	"1.2.840.113549.1.1.10": {name: "RSA-PSS", role: sig},
	"1.2.840.113549.1.1.2":  {"RSA", sig, 0, "MD2"}, "1.2.840.113549.1.1.4": {"RSA", sig, 0, "MD5"},
	"1.2.840.113549.1.1.5": {"RSA", sig, 0, "SHA-1"}, "1.2.840.113549.1.1.14": {"RSA", sig, 0, "SHA-224"},
	"1.2.840.113549.1.1.11": {"RSA", sig, 0, "SHA-256"}, "1.2.840.113549.1.1.12": {"RSA", sig, 0, "SHA-384"},
	"1.2.840.113549.1.1.13":   {"RSA", sig, 0, "SHA-512"},
	"2.16.840.1.101.3.4.3.14": {"RSA", sig, 0, "SHA3-256"}, "2.16.840.1.101.3.4.3.15": {"RSA", sig, 0, "SHA3-384"},
	"2.16.840.1.101.3.4.3.16": {"RSA", sig, 0, "SHA3-512"},
	"1.2.840.10045.2.1":       {name: "EC", role: policy.RoleKey}, "1.2.840.10045.4.1": {"ECDSA", sig, 0, "SHA-1"},
	"1.2.840.10045.4.3.1": {"ECDSA", sig, 0, "SHA-224"}, "1.2.840.10045.4.3.2": {"ECDSA", sig, 0, "SHA-256"},
	"1.2.840.10045.4.3.3": {"ECDSA", sig, 0, "SHA-384"}, "1.2.840.10045.4.3.4": {"ECDSA", sig, 0, "SHA-512"},
	"2.16.840.1.101.3.4.3.10": {"ECDSA", sig, 0, "SHA3-256"}, "2.16.840.1.101.3.4.3.11": {"ECDSA", sig, 0, "SHA3-384"},
	"2.16.840.1.101.3.4.3.12": {"ECDSA", sig, 0, "SHA3-512"},
	"1.2.840.10040.4.1":       {name: "DSA", role: sig}, "1.2.840.10040.4.3": {"DSA", sig, 0, "SHA-1"},
	"2.16.840.1.101.3.4.3.1": {"DSA", sig, 0, "SHA-224"}, "2.16.840.1.101.3.4.3.2": {"DSA", sig, 0, "SHA-256"},
	"1.2.840.113549.1.3.1": {name: "DH", role: kex}, "1.2.840.10046.2.1": {name: "DH", role: kex},
	"1.3.101.110": {name: "X25519", role: kex, bits: 255}, "1.3.101.111": {name: "X448", role: kex, bits: 448},
	"1.3.101.112": {name: "Ed25519", role: sig, bits: 255}, "1.3.101.113": {name: "Ed448", role: sig, bits: 448},

	// Key agreement schemes of CMS (RFC 5753, RFC 8418).
	"1.3.133.16.840.63.0.2": {name: "ECDH", role: kex},
	"1.3.132.1.11.0":        {name: "ECDH", role: kex}, "1.3.132.1.11.1": {name: "ECDH", role: kex},
	"1.3.132.1.11.2": {name: "ECDH", role: kex}, "1.3.132.1.11.3": {name: "ECDH", role: kex},
	"1.2.840.113549.1.9.16.3.19": {name: "ECDH", role: kex}, "1.2.840.113549.1.9.16.3.20": {name: "ECDH", role: kex},
	"1.2.840.113549.1.9.16.3.21": {name: "ECDH", role: kex},

	// Hashes.
	"1.2.840.113549.2.5": {name: "MD5", role: hsh}, "1.3.14.3.2.26": {name: "SHA-1", role: hsh},
	"2.16.840.1.101.3.4.2.1": {name: "SHA-256", role: hsh}, "2.16.840.1.101.3.4.2.2": {name: "SHA-384", role: hsh},
	"2.16.840.1.101.3.4.2.3": {name: "SHA-512", role: hsh}, "2.16.840.1.101.3.4.2.4": {name: "SHA-224", role: hsh},
	"2.16.840.1.101.3.4.2.8": {name: "SHA3-256", role: hsh}, "2.16.840.1.101.3.4.2.9": {name: "SHA3-384", role: hsh},
	"2.16.840.1.101.3.4.2.10": {name: "SHA3-512", role: hsh}, "2.16.840.1.101.3.4.2.12": {name: "SHAKE256", role: hsh},

	// Ciphers.
	"1.2.840.113549.3.7": {name: "3DES-CBC", role: cip, bits: 168}, "1.2.840.113549.3.2": {name: "RC2-CBC", role: cip},
	"1.2.840.113549.3.4": {name: "RC4", role: cip}, "1.3.14.3.2.7": {name: "DES-CBC", role: cip, bits: 56},
	"1.2.840.113533.7.66.10":     {name: "CAST5-CBC", role: cip},
	"1.2.840.113549.1.9.16.3.18": {name: "ChaCha20-Poly1305", role: cip, bits: 256},
	"1.2.840.113549.1.9.16.3.6":  {name: "3DES-KW", role: cip, bits: 168},

	// Password-based encryption (RFC 8018, RFC 7292 appendix C).
	"1.2.840.113549.1.5.3":    {name: "DES-CBC", role: cip, bits: 56, hash: "MD5"},
	"1.2.840.113549.1.5.10":   {name: "DES-CBC", role: cip, bits: 56, hash: "SHA-1"},
	"1.2.840.113549.1.5.12":   {name: "PBKDF2", role: hsh},
	"1.2.840.113549.1.12.1.1": {name: "RC4", role: cip, bits: 128}, "1.2.840.113549.1.12.1.2": {name: "RC4", role: cip, bits: 40},
	"1.2.840.113549.1.12.1.3": {name: "3DES-CBC", role: cip, bits: 168}, "1.2.840.113549.1.12.1.4": {name: "3DES-CBC", role: cip, bits: 112},
	"1.2.840.113549.1.12.1.5": {name: "RC2-CBC", role: cip, bits: 128}, "1.2.840.113549.1.12.1.6": {name: "RC2-CBC", role: cip, bits: 40},
}

func init() {
	// The AES identifiers follow one pattern (NIST CSOR).
	for i, bits := range []int{128, 192, 256} {
		for _, m := range []struct {
			arc  int
			mode string
		}{{1, "ECB"}, {2, "CBC"}, {5, "KW"}, {6, "GCM"}, {7, "CCM"}, {8, "KWP"}} {
			oid := fmt.Sprintf("2.16.840.1.101.3.4.1.%d", i*20+m.arc)
			oids[oid] = named{name: fmt.Sprintf("AES-%d-%s", bits, m.mode), role: cip, bits: bits}
		}
	}
}

func use(name string, role policy.Role, oid string, bits int, curve string) AlgorithmUse {
	return AlgorithmUse{AlgorithmInfo: policy.AlgorithmInfo{Name: name, Role: role, OID: oid, Bits: bits, Curve: curve}}
}

// byOID names an identifier; an unknown one is named by its number.
func byOID(oid asn1.ObjectIdentifier, role policy.Role) []AlgorithmUse {
	s := oid.String()
	if a := pqkey.ByOID(oid); a != nil {
		if role == policy.RoleUnknown || role == policy.RoleKey {
			role = kex
			if a.Signs {
				role = sig
			}
		}
		name := a.Family
		if p, ok := a.Params.(fmt.Stringer); ok {
			name = p.String()
		} else {
			name = pqName(oid)
		}
		return []AlgorithmUse{use(name, role, s, 0, "")}
	}
	n, ok := oids[s]
	if !ok {
		return []AlgorithmUse{use(s, role, s, 0, "")}
	}
	out := []AlgorithmUse{use(n.name, n.role, s, n.bits, "")}
	if n.hash != "" {
		out = append(out, use(n.hash, hsh, "", 0, ""))
	}
	return out
}

// pqName names the post-quantum algorithms whose parameters have no name of
// their own.
func pqName(oid asn1.ObjectIdentifier) string {
	for _, a := range composite.SignatureAlgorithms() {
		if a.OID().Equal(oid) {
			return a.String()
		}
	}
	for _, a := range composite.KEMAlgorithms() {
		if a.OID().Equal(oid) {
			return a.String()
		}
	}
	switch a := pqkey.ByOID(oid); string(a.Family) {
	case string(pqkey.HSS):
		return "HSS/LMS"
	case string(pqkey.XMSS):
		return "XMSS"
	case string(pqkey.XMSSMT):
		return "XMSS^MT"
	default:
		return string(a.Family)
	}
}

var curves = map[string]struct {
	name string
	bits int
}{
	"1.2.840.10045.3.1.1": {"P-192", 192}, "1.3.132.0.33": {"P-224", 224}, "1.2.840.10045.3.1.7": {"P-256", 256},
	"1.3.132.0.34": {"P-384", 384}, "1.3.132.0.35": {"P-521", 521}, "1.3.132.0.10": {"secp256k1", 256},
	"1.3.36.3.3.2.8.1.1.7": {"brainpoolP256r1", 256}, "1.3.36.3.3.2.8.1.1.11": {"brainpoolP384r1", 384},
	"1.3.36.3.3.2.8.1.1.13":  {"brainpoolP512r1", 512},
	"1.3.6.1.4.1.11591.15.1": {"Ed25519", 255}, "1.3.6.1.4.1.3029.1.5.1": {"Curve25519", 255},
}

// keyUse describes the algorithm of a public key.
func keyUse(k pkix.PublicKeyInfo) AlgorithmUse {
	u := byOID(k.Algorithm.Algorithm, policy.RoleKey)[0]
	if pqkey.ByOID(k.Algorithm.Algorithm) != nil {
		return u
	}
	if n := k.Bits(); n != 0 {
		u.Bits = n
	}
	if c, ok := k.Curve(); ok {
		if named, ok := curves[c.String()]; ok {
			u.Curve, u.Bits = named.name, named.bits
		}
	}
	return u
}

// publicUse describes a public key of the standard library or of this
// module.
func publicUse(pub crypto.PublicKey) (AlgorithmUse, bool) {
	info, err := pkix.NewPublicKeyInfo(pub)
	if err != nil {
		return AlgorithmUse{}, false
	}
	return keyUse(info), true
}
