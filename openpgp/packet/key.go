package packet

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"slices"

	"recursiveai.org/go/onecrypto/policy"
)

// PublicKey is a public key or public subkey packet (RFC 9580 5.5), and the
// public part of a secret one.
type PublicKey struct {
	// Subkey is true for a subkey packet.
	Subkey bool
	// Version is 3, 4, 5 (LibrePGP) or 6.
	Version uint8
	// Created is the creation time in seconds since 1970.
	Created uint32
	// ValidDays is the version 3 lifetime, 0 for none.
	ValidDays uint16
	Algorithm PublicKeyAlgorithm

	// The key material, by algorithm:
	//   RSA: MPIs n, e. DSA: p, q, g, y. Elgamal: p, g, y.
	//   ECDSA, EdDSALegacy: Curve, MPIs point. ECDH: also KDF.
	//   Kyber: Curve, MPIs point, KEM.
	//   X25519, X448, Ed25519, Ed448, those of RFC 9980 and unknown
	//   algorithms: Raw.
	Curve []byte // the curve OID contents, without tag and length
	MPIs  []MPI
	KDF   []byte // ECDH KDF parameters, without the length octet
	Raw   []byte
	// KEM is the ML-KEM public key of a LibrePGP Kyber key.
	KEM []byte
}

// Tag returns the packet type.
func (k *PublicKey) Tag() Tag {
	if k.Subkey {
		return TagPublicSubkey
	}
	return TagPublicKey
}

// AppendBody appends the packet body.
func (k *PublicKey) AppendBody(dst []byte) ([]byte, error) {
	dst = append(dst, k.Version)
	dst = be32(dst, k.Created)
	if k.Version == 3 {
		dst = be16(dst, k.ValidDays)
	}
	dst = append(dst, byte(k.Algorithm))
	m, err := k.appendMaterial(nil)
	if err != nil {
		return nil, err
	}
	if k.Version >= 5 {
		dst = be32(dst, uint32(len(m)))
	}
	return append(dst, m...), nil
}

func (k *PublicKey) appendMaterial(dst []byte) ([]byte, error) {
	if k.Raw != nil {
		return append(dst, k.Raw...), nil
	}
	if k.Curve != nil {
		if len(k.Curve) == 0 || len(k.Curve) >= 255 {
			return nil, malformed("curve identifier")
		}
		dst = append(append(dst, byte(len(k.Curve))), k.Curve...)
	}
	dst, err := appendMPIs(dst, k.MPIs)
	if err != nil {
		return nil, err
	}
	if k.Algorithm == Kyber && k.Curve != nil {
		return append(be32(dst, uint32(len(k.KEM))), k.KEM...), nil
	}
	if k.Algorithm == ECDH && k.Curve != nil {
		if len(k.KDF) >= 255 {
			return nil, malformed("KDF parameters")
		}
		dst = append(append(dst, byte(len(k.KDF))), k.KDF...)
	}
	return dst, nil
}

// nativeSize is the public key size of the algorithms with fixed size keys
// (RFC 9580 5.5.5 and RFC 9980).
func nativeSize(a PublicKeyAlgorithm) int {
	switch a {
	case X25519, Ed25519:
		return 32
	case X448:
		return 56
	case Ed448:
		return 57
	case MLDSA65Ed25519:
		return 32 + 1952
	case MLDSA87Ed448:
		return 57 + 2592
	case SLHDSASHAKE128s, SLHDSASHAKE128f:
		return 32
	case SLHDSASHAKE256s:
		return 64
	case MLKEM768X25519:
		return 32 + 1184
	case MLKEM1024X448:
		return 56 + 1568
	}
	return 0
}

// readMaterial reads the algorithm's public fields from c. known is false for
// an algorithm this package does not decode.
func (k *PublicKey) readMaterial(c *cursor, l policy.Limits) (known bool, err error) {
	curve := func() {
		n := c.byte()
		if n == 0 || n == 0xff {
			c.bad = true
		}
		k.Curve = c.take(int(n))
	}
	switch k.Algorithm {
	case RSA, RSAEncryptOnly, RSASignOnly:
		err = c.mpis(2, l, &k.MPIs)
	case DSA:
		err = c.mpis(4, l, &k.MPIs)
	case Elgamal:
		err = c.mpis(3, l, &k.MPIs)
	case ECDSA, EdDSALegacy:
		curve()
		err = c.mpis(1, l, &k.MPIs)
	case ECDH:
		curve()
		if err = c.mpis(1, l, &k.MPIs); err == nil {
			n := c.byte()
			if n == 0 || n == 0xff {
				c.bad = true
			}
			k.KDF = c.take(int(n))
		}
	case X25519, X448, Ed25519, Ed448, MLDSA65Ed25519, MLDSA87Ed448, SLHDSASHAKE128s, SLHDSASHAKE128f,
		SLHDSASHAKE256s, MLKEM768X25519, MLKEM1024X448:
		k.Raw = c.take(nativeSize(k.Algorithm))
	case Kyber:
		curve()
		if err = c.mpis(1, l, &k.MPIs); err == nil {
			n := c.uint32()
			if int64(n) > int64(len(c.b)) {
				c.bad = true
			} else {
				k.KEM = c.take(int(n))
			}
		}
	default:
		return false, nil
	}
	if err == nil && c.bad {
		err = malformed("key")
	}
	return true, err
}

// readPublic reads the public part at the start of a key packet body. It
// returns a nil key for a version it does not decode.
func readPublic(c *cursor, subkey bool, l policy.Limits) (*PublicKey, error) {
	k := &PublicKey{Subkey: subkey, Version: c.byte()}
	if k.Version < 3 || k.Version > 6 {
		if c.bad {
			return nil, malformed("key")
		}
		return nil, nil
	}
	k.Created = c.uint32()
	if k.Version == 3 {
		k.ValidDays = c.uint16()
	}
	k.Algorithm = PublicKeyAlgorithm(c.byte())
	if c.bad {
		return nil, malformed("key")
	}
	// Version 3 keys are RSA only (RFC 9580 5.5.2.1).
	if k.Version == 3 && (k.Algorithm < RSA || k.Algorithm > RSASignOnly) {
		return nil, malformed("version 3 key: not RSA")
	}
	if k.Version >= 5 {
		n := c.uint32()
		if int64(n) > int64(len(c.b)) {
			return nil, malformed("key material length")
		}
		m := &cursor{b: c.take(int(n))}
		known, err := k.readMaterial(m, l)
		if err != nil {
			return nil, err
		}
		if !known {
			k.Raw = m.rest()
		} else if len(m.b) != 0 {
			return nil, malformed("key: excess key material")
		}
		return k, nil
	}
	known, err := k.readMaterial(c, l)
	if err != nil {
		return nil, err
	}
	if !known {
		// The end of the public part cannot be found: it is kept whole.
		k.Raw = c.rest()
	}
	return k, nil
}

// Known reports whether the key material was decoded.
func (k *PublicKey) Known() bool {
	switch k.Algorithm {
	case RSA, RSAEncryptOnly, RSASignOnly, DSA, Elgamal, ECDSA, EdDSALegacy, ECDH, X25519, X448, Ed25519, Ed448,
		Kyber, MLDSA65Ed25519, MLDSA87Ed448, SLHDSASHAKE128s, SLHDSASHAKE128f, SLHDSASHAKE256s, MLKEM768X25519,
		MLKEM1024X448:
		return true
	}
	return false
}

// Fingerprint returns the key's fingerprint (RFC 9580 5.5.4): 16 octets for
// version 3, 20 for version 4, 32 for versions 5 and 6. It returns nil for a
// key that cannot be encoded.
func (k *PublicKey) Fingerprint() []byte {
	if k.Version == 3 {
		if len(k.MPIs) != 2 {
			return nil
		}
		s := md5.Sum(append(slices.Clone(k.MPIs[0].Bytes), k.MPIs[1].Bytes...))
		return s[:]
	}
	p, err := k.HashInput(nil)
	if err != nil {
		return nil
	}
	if k.Version == 4 {
		s := sha1.Sum(p)
		return s[:]
	}
	s := sha256.Sum256(p)
	return s[:]
}

// HashInput appends the form in which the key enters fingerprints and
// signatures: a marker octet, the length and the public key body (RFC 9580
// 5.2.4).
func (k *PublicKey) HashInput(dst []byte) ([]byte, error) {
	body, err := k.AppendBody(nil)
	if err != nil {
		return nil, err
	}
	switch k.Version {
	case 5, 6:
		marker := byte(0x9a)
		if k.Version == 6 {
			marker = 0x9b
		}
		dst = be32(append(dst, marker), uint32(len(body)))
	default:
		if len(body) > 0xffff {
			return nil, malformed("key: too long")
		}
		dst = be16(append(dst, 0x99), uint16(len(body)))
	}
	return append(dst, body...), nil
}

// KeyID returns the 8-octet key ID (RFC 9580 5.5.4), and zeros for a key that
// cannot be encoded.
func (k *PublicKey) KeyID() [8]byte {
	var id [8]byte
	if k.Version == 3 {
		if len(k.MPIs) == 2 {
			n := k.MPIs[0].Bytes
			copy(id[8-min(8, len(n)):], n[len(n)-min(8, len(n)):])
		}
		return id
	}
	f := k.Fingerprint()
	if len(f) < 8 {
		return id
	}
	if k.Version == 4 {
		copy(id[:], f[len(f)-8:])
	} else {
		copy(id[:], f)
	}
	return id
}

// SecretKey is a secret key or secret subkey packet (RFC 9580 5.5.3). The
// secret fields are not decoded here.
type SecretKey struct {
	PublicKey
	Protection Protection
	// Data is what follows the protection parameters: the encrypted secret
	// fields, or the plain ones with their checksum. It is secret.
	Data []byte `json:"-"`
}

// String names the key without showing any of its secret data.
func (k SecretKey) String() string {
	return "openpgp secret key " + hex.EncodeToString(k.Fingerprint())
}

// GoString is String.
func (k SecretKey) GoString() string { return k.String() }

// Protection says how the secret fields of a key are encrypted.
type Protection struct {
	// Usage is the S2K usage octet: 0 for none, 253 AEAD, 254 CFB with
	// SHA-1, 255 CFB with a checksum, and any other value the cipher of the
	// legacy form.
	Usage  uint8
	Cipher CipherAlgorithm
	AEAD   AEADAlgorithm
	S2K    *S2K
	// IV is the initialization vector or nonce.
	IV []byte
	// Opaque holds the parameters as read when the cipher, mode or S2K is
	// unknown; the other fields are then incomplete.
	Opaque []byte
}

// Tag returns the packet type.
func (k *SecretKey) Tag() Tag {
	if k.Subkey {
		return TagSecretSubkey
	}
	return TagSecretKey
}

// AppendBody appends the packet body.
func (k *SecretKey) AppendBody(dst []byte) ([]byte, error) {
	dst, err := k.PublicKey.AppendBody(dst)
	if err != nil {
		return nil, err
	}
	p := &k.Protection
	dst = append(dst, p.Usage)
	params := p.Opaque
	if params == nil && p.Usage != 0 {
		if p.Usage >= 253 {
			params = append(params, byte(p.Cipher))
			if p.Usage == 253 {
				params = append(params, byte(p.AEAD))
			}
			if p.S2K == nil {
				return nil, malformed("secret key: no S2K")
			}
			s := p.S2K.append(nil)
			if k.Version == 6 && p.Usage != 255 {
				params = append(params, byte(len(s)))
			}
			params = append(params, s...)
		}
		params = append(params, p.IV...)
	}
	switch {
	case k.Version == 5:
		// LibrePGP: a count of the parameters even when there are none, and a
		// count of the secret data.
		dst = append(append(dst, byte(len(params))), params...)
		n := len(k.Data) - checksumSize(p)
		if n < 0 {
			return nil, malformed("secret key: no checksum")
		}
		dst = be32(dst, uint32(n))
	case k.Version == 6 && p.Usage != 0:
		dst = append(append(dst, byte(len(params))), params...)
	default:
		dst = append(dst, params...)
	}
	return append(dst, k.Data...), nil
}

// checksumSize is the size of the checksum that follows the secret fields,
// which the LibrePGP version 5 count leaves out.
func checksumSize(p *Protection) int {
	// What GnuPG's own string-to-key type holds has none.
	if (p.Usage == 0 || p.Usage == 255) && (p.S2K == nil || p.S2K.Type != S2KGNU) {
		return 2
	}
	return 0
}

func readSecret(c *cursor, pub *PublicKey, l policy.Limits) (Packet, error) {
	bad := malformed("secret key")
	k := &SecretKey{PublicKey: *pub}
	p := &k.Protection
	p.Usage = c.byte()
	var params *cursor
	var count uint32 // of the version 5 secret data
	switch {
	case c.bad:
		return nil, bad
	case k.Version == 5:
		params = &cursor{b: c.take(int(c.byte()))}
		count = c.uint32()
	case k.Version == 6 && p.Usage != 0:
		params = &cursor{b: c.take(int(c.byte()))}
	default:
		params = c
	}
	if c.bad {
		return nil, bad
	}
	if p.Usage != 0 {
		start := params.b
		known := true
		if p.Usage >= 253 {
			p.Cipher = CipherAlgorithm(params.byte())
			if p.Usage == 253 {
				p.AEAD = AEADAlgorithm(params.byte())
			}
			scope := params
			if k.Version == 6 && p.Usage != 255 {
				scope = &cursor{b: params.take(int(params.byte()))}
			}
			s2k, ok := readS2K(scope)
			if scope.bad || params.bad {
				return nil, bad
			}
			p.S2K, known = s2k, ok
			if scope != params && ok && len(scope.b) != 0 {
				return nil, bad
			}
		} else {
			p.Cipher = CipherAlgorithm(p.Usage)
		}
		var iv int
		switch {
		case !known:
		case p.Usage == 253:
			iv = p.AEAD.NonceSize()
			known = iv != 0
		case p.S2K != nil && p.S2K.Type == S2KGNU:
			// GnuPG stores no secret and so no IV.
		default:
			iv = p.Cipher.BlockSize()
			known = iv != 0
		}
		if known {
			p.IV = params.take(iv)
			if p.S2K != nil && p.S2K.Type == S2KGNU {
				p.IV = nil
			}
		} else if params != c {
			p.Opaque = start
			params.rest()
		} else {
			// Where the parameters end cannot be told: keep them with the data.
			p.Opaque, p.S2K = []byte{}, nil
			p.Cipher, p.AEAD = 0, 0
			if p.Usage >= 253 {
				p.Cipher = CipherAlgorithm(start[0])
			} else {
				p.Cipher = CipherAlgorithm(p.Usage)
			}
			k.Data = start
			return k, nil
		}
		if params.bad {
			return nil, bad
		}
	}
	if params != c && len(params.b) != 0 {
		return nil, bad
	}
	k.Data = c.rest()
	if k.Version == 5 && int64(count)+int64(checksumSize(p)) != int64(len(k.Data)) {
		return nil, bad
	}
	if p.Usage == 0 && len(k.Data) == 0 {
		return nil, bad
	}
	return k, nil
}
