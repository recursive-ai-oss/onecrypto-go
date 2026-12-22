package packet

// PublicKeyAlgorithm is a public-key algorithm identifier (RFC 9580 9.1).
type PublicKeyAlgorithm uint8

// The public-key algorithms.
const (
	RSA            PublicKeyAlgorithm = 1
	RSAEncryptOnly PublicKeyAlgorithm = 2
	RSASignOnly    PublicKeyAlgorithm = 3
	Elgamal        PublicKeyAlgorithm = 16
	DSA            PublicKeyAlgorithm = 17
	ECDH           PublicKeyAlgorithm = 18
	ECDSA          PublicKeyAlgorithm = 19
	EdDSALegacy    PublicKeyAlgorithm = 22
	X25519         PublicKeyAlgorithm = 25
	X448           PublicKeyAlgorithm = 26
	Ed25519        PublicKeyAlgorithm = 27
	Ed448          PublicKeyAlgorithm = 28

	// Kyber is LibrePGP's composite of ECDH and ML-KEM (draft-koch-librepgp).
	Kyber PublicKeyAlgorithm = 8

	// The algorithms of RFC 9980.
	MLDSA65Ed25519  PublicKeyAlgorithm = 30
	MLDSA87Ed448    PublicKeyAlgorithm = 31
	SLHDSASHAKE128s PublicKeyAlgorithm = 32
	SLHDSASHAKE128f PublicKeyAlgorithm = 33
	SLHDSASHAKE256s PublicKeyAlgorithm = 34
	MLKEM768X25519  PublicKeyAlgorithm = 35
	MLKEM1024X448   PublicKeyAlgorithm = 36
)

// HashAlgorithm is a hash algorithm identifier (RFC 9580 9.5).
type HashAlgorithm uint8

// The hash algorithms.
const (
	MD5       HashAlgorithm = 1
	SHA1      HashAlgorithm = 2
	RIPEMD160 HashAlgorithm = 3
	SHA256    HashAlgorithm = 8
	SHA384    HashAlgorithm = 9
	SHA512    HashAlgorithm = 10
	SHA224    HashAlgorithm = 11
	SHA3_256  HashAlgorithm = 12
	SHA3_512  HashAlgorithm = 14
)

// CipherAlgorithm is a symmetric cipher identifier (RFC 9580 9.3).
type CipherAlgorithm uint8

// The ciphers.
const (
	IDEA        CipherAlgorithm = 1
	TripleDES   CipherAlgorithm = 2
	CAST5       CipherAlgorithm = 3
	Blowfish    CipherAlgorithm = 4
	AES128      CipherAlgorithm = 7
	AES192      CipherAlgorithm = 8
	AES256      CipherAlgorithm = 9
	Twofish     CipherAlgorithm = 10
	Camellia128 CipherAlgorithm = 11
	Camellia192 CipherAlgorithm = 12
	Camellia256 CipherAlgorithm = 13
)

// BlockSize returns the cipher's block size in octets, or 0 for an unknown
// identifier.
func (c CipherAlgorithm) BlockSize() int {
	switch c {
	case IDEA, TripleDES, CAST5, Blowfish:
		return 8
	case AES128, AES192, AES256, Twofish, Camellia128, Camellia192, Camellia256:
		return 16
	}
	return 0
}

// AEADAlgorithm is an AEAD mode identifier (RFC 9580 9.6).
type AEADAlgorithm uint8

// The AEAD modes.
const (
	EAX AEADAlgorithm = 1
	OCB AEADAlgorithm = 2
	GCM AEADAlgorithm = 3
)

// NonceSize returns the size of the mode's nonce, or 0 for an unknown
// identifier.
func (a AEADAlgorithm) NonceSize() int {
	switch a {
	case EAX:
		return 16
	case OCB:
		return 15
	case GCM:
		return 12
	}
	return 0
}

// CompressionAlgorithm is a compression identifier (RFC 9580 9.4).
type CompressionAlgorithm uint8

// The compression algorithms.
const (
	Uncompressed CompressionAlgorithm = 0
	ZIP          CompressionAlgorithm = 1
	ZLIB         CompressionAlgorithm = 2
	BZip2        CompressionAlgorithm = 3
)
