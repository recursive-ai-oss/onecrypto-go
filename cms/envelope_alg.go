package cms

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"encoding/asn1"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/legacy"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

func aesOID(n int) asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, n}
}

var (
	oidDESEDE3CBC = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidRC2CBC     = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 2}

	// Key transport (RFC 3370 4.2, RFC 3560).
	oidRSAESOAEP  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}
	oidPSpecified = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 9}

	// Keys of the originator of a key agreement (RFC 5753 3.1.1, RFC 8418 3.1).
	oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidX25519      = asn1.ObjectIdentifier{1, 3, 101, 110}
	oidX448        = asn1.ObjectIdentifier{1, 3, 101, 111}

	// Password recipients (RFC 3211, RFC 8018).
	oidPWRIKEK = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 9}
	oidPBKDF2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}

	// Triple DES key wrap (RFC 3217).
	oid3DESWrap = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 6}

	// The KEM recipient, as the type of an other recipient (RFC 9629 3).
	oidORIKEM = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 13, 3}
)

var prfOIDs = []struct {
	oid  asn1.ObjectIdentifier
	hash crypto.Hash
}{
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}, crypto.SHA1},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 8}, crypto.SHA224},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}, crypto.SHA256},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}, crypto.SHA384},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}, crypto.SHA512},
}

// The key derivation schemes of key agreement: the ANSI X9.63 KDF (RFC 5753
// 7.1.4, standard and cofactor Diffie-Hellman, which agree on curves of
// cofactor one) and HKDF (RFC 8418 2.2).
var kdfSchemes = []struct {
	oid  asn1.ObjectIdentifier
	hash crypto.Hash
	hkdf bool
}{
	{asn1.ObjectIdentifier{1, 3, 132, 1, 11, 1}, crypto.SHA256, false},
	{asn1.ObjectIdentifier{1, 3, 132, 1, 11, 2}, crypto.SHA384, false},
	{asn1.ObjectIdentifier{1, 3, 132, 1, 11, 3}, crypto.SHA512, false},
	{asn1.ObjectIdentifier{1, 3, 132, 1, 11, 0}, crypto.SHA224, false},
	{asn1.ObjectIdentifier{1, 3, 133, 16, 840, 63, 0, 2}, crypto.SHA1, false},
	{asn1.ObjectIdentifier{1, 3, 132, 1, 14, 0}, crypto.SHA224, false},
	{asn1.ObjectIdentifier{1, 3, 132, 1, 14, 1}, crypto.SHA256, false},
	{asn1.ObjectIdentifier{1, 3, 132, 1, 14, 2}, crypto.SHA384, false},
	{asn1.ObjectIdentifier{1, 3, 132, 1, 14, 3}, crypto.SHA512, false},
	{asn1.ObjectIdentifier{1, 3, 133, 16, 840, 63, 0, 3}, crypto.SHA1, false},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 19}, crypto.SHA256, true},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 20}, crypto.SHA384, true},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 21}, crypto.SHA512, true},
}

// hashAlgorithm names a hash for the policy.
func hashAlgorithm(h crypto.Hash) policy.Algorithm {
	switch h {
	case hashSHAKE256:
		return policy.SHAKE256
	case hashSHAKE128:
		return policy.SHAKE128
	}
	if a := policy.HashAlgorithm(h); a != "" {
		return a
	}
	return policy.Algorithm(h.String())
}

// contentCipher is a content-encryption algorithm.
type contentCipher struct {
	name     policy.Algorithm
	oid      asn1.ObjectIdentifier
	keyLen   int // 0 for RC2, whose parameters give it
	aead     bool
	isLegacy bool
}

var contentCiphers = []contentCipher{
	{policy.AES128CBC, aesOID(2), 16, false, false},
	{policy.AES192CBC, aesOID(22), 24, false, false},
	{policy.AES256CBC, aesOID(42), 32, false, false},
	{policy.AES128GCM, aesOID(6), 16, true, false},
	{policy.AES192GCM, aesOID(26), 24, true, false},
	{policy.AES256GCM, aesOID(46), 32, true, false},
	{policy.AES128CCM, aesOID(7), 16, true, false},
	{policy.AES192CCM, aesOID(27), 24, true, false},
	{policy.AES256CCM, aesOID(47), 32, true, false},
	{policy.TripleDESCBC, oidDESEDE3CBC, 24, false, true},
	{policy.RC2CBC, oidRC2CBC, 0, false, true},
}

func (c contentCipher) isCCM() bool {
	return c.name == policy.AES128CCM || c.name == policy.AES192CCM || c.name == policy.AES256CCM
}

// contentAlgorithm is a content cipher with its parameters.
type contentAlgorithm struct {
	contentCipher
	iv      []byte // or the nonce of GCM and CCM
	tagLen  int    // GCM and CCM
	rc2Bits int
}

// The most octets a GCM nonce read from a message may have.
const maxNonce = 1024

func parseContentAlgorithm(a pkix.AlgorithmIdentifier) (contentAlgorithm, error) {
	var c contentAlgorithm
	found := false
	for _, k := range contentCiphers {
		if k.oid.Equal(a.Algorithm) {
			c.contentCipher, found = k, true
			break
		}
	}
	if !found {
		return c, unsupported("content encryption algorithm " + a.Algorithm.String())
	}
	bad := malformed("content encryption parameters")
	if a.Parameters == nil {
		return c, bad
	}
	e, err := der.Options{MaxDepth: 8, MaxElements: 16}.Decode(a.Parameters)
	if err != nil {
		return c, bad
	}
	octets := func(e der.Element) ([]byte, bool) {
		if !e.IsUniversal(der.TagOctetString) {
			return nil, false
		}
		v, err := e.OctetString()
		return v, err == nil
	}
	ok := false
	switch {
	case c.aead:
		// RFC 5084 3.1 and 3.2: the nonce and, by default 12, the length of
		// the tag.
		f, err := e.ChildrenMax(2)
		if err != nil || !e.IsUniversal(der.TagSequence) || len(f) < 1 || len(f) > 2 {
			return c, bad
		}
		c.iv, ok = octets(f[0])
		c.tagLen = 12
		if len(f) == 2 {
			n, err := f[1].Int64()
			if err != nil || !f[1].IsUniversal(der.TagInteger) || n < 4 || n > 16 {
				return c, bad
			}
			c.tagLen = int(n)
		}
		switch {
		case c.isCCM():
			// CCM also has tags of 4 and 6 octets, too short to stop a
			// forger; they are not read.
			if c.tagLen%2 != 0 {
				return c, bad
			}
			if c.tagLen < 8 {
				return c, unsupported("a CCM tag shorter than 8 octets")
			}
			ok = ok && len(c.iv) >= 7 && len(c.iv) <= 13
		case c.tagLen < 12:
			return c, bad
		default:
			ok = ok && len(c.iv) >= 1 && len(c.iv) <= maxNonce
		}
	case c.name == policy.RC2CBC:
		// RFC 3370 5.2.
		f, err := e.ChildrenMax(2)
		if err != nil || !e.IsUniversal(der.TagSequence) || len(f) != 2 || !f[0].IsUniversal(der.TagInteger) {
			return c, bad
		}
		v, err := f[0].Int64()
		if err != nil {
			return c, bad
		}
		// RFC 2268 6: the common effective lengths are written as codes.
		switch {
		case v == 160:
			c.rc2Bits = 40
		case v == 120:
			c.rc2Bits = 64
		case v == 58:
			c.rc2Bits = 128
		case v >= 256 && v <= 1024 && v%8 == 0:
			c.rc2Bits = int(v)
		default:
			return c, unsupported("RC2 parameter version")
		}
		c.keyLen = c.rc2Bits / 8
		c.iv, ok = octets(f[1])
		ok = ok && len(c.iv) == 8
	default:
		c.iv, ok = octets(e)
		size := 16
		if c.name == policy.TripleDESCBC {
			size = 8
		}
		ok = ok && len(c.iv) == size
	}
	if !ok {
		return c, bad
	}
	return c, nil
}

// block returns the block cipher of an AES or Triple DES content cipher.
func (c contentAlgorithm) block(key []byte) (cipher.Block, error) {
	if c.name == policy.TripleDESCBC {
		b, err := des.NewTripleDESCipher(key)
		if err != nil {
			return nil, errs.Wrap(errs.ErrUnsupported, "cms: Triple DES is not available", err)
		}
		return b, nil
	}
	return aes.NewCipher(key)
}

// cbcDecrypter returns the decrypter of a CBC content cipher.
func (c contentAlgorithm) cbcDecrypter(key []byte) (cipher.BlockMode, error) {
	if c.name == policy.RC2CBC {
		k, err := legacy.NewRC2(key, c.rc2Bits)
		if err != nil {
			return nil, err
		}
		return legacy.NewCBCDecrypter(k, c.iv)
	}
	b, err := c.block(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewCBCDecrypter(b, c.iv), nil
}

// keyWrap is a key-wrap algorithm.
type keyWrap struct {
	oid    asn1.ObjectIdentifier
	keyLen int
	padded bool
	triple bool
}

var keyWraps = []keyWrap{
	{aesOID(5), 16, false, false},
	{aesOID(25), 24, false, false},
	{aesOID(45), 32, false, false},
	{aesOID(8), 16, true, false},
	{aesOID(28), 24, true, false},
	{aesOID(48), 32, true, false},
	{oid3DESWrap, 24, false, true},
}

func keyWrapByOID(a pkix.AlgorithmIdentifier) (keyWrap, error) {
	for _, w := range keyWraps {
		if w.oid.Equal(a.Algorithm) {
			// RFC 3565 2.3.2 leaves the parameters out; Windows writes NULL.
			if !a.HasNullOrNoParameters() {
				return keyWrap{}, malformed("key wrap parameters")
			}
			return w, nil
		}
	}
	return keyWrap{}, unsupported("key wrap algorithm " + a.Algorithm.String())
}
