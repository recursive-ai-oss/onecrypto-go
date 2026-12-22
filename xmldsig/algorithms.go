package xmldsig

import (
	"crypto"
	_ "crypto/md5"  // registered to check existing signatures only
	_ "crypto/sha1" // registered to check existing signatures only
	_ "crypto/sha256"
	_ "crypto/sha3"
	_ "crypto/sha512"
)

// The transform algorithms, besides the canonicalization methods.
const (
	// EnvelopedSignature removes the signature holding the transform from
	// what is signed (XML Signature 1.1 section 6.6.4).
	EnvelopedSignature = Namespace + "enveloped-signature"
	// Base64 digests the decoded octets of base64 text (section 6.6.2).
	Base64 = Namespace + "base64"
	// XPathFilter2 is XPath Filter 2.0, accepted in one form only: subtracting
	// every ds:Signature element, which lets signatures be added later.
	XPathFilter2 = "http://www.w3.org/2002/06/xmldsig-filter2"
)

// Namespaces of RFC 9231.
const (
	xencNamespace = "http://www.w3.org/2001/04/xmlenc#"
	more2001      = "http://www.w3.org/2001/04/xmldsig-more#"
	more2007      = "http://www.w3.org/2007/05/xmldsig-more#"
	more2021      = "http://www.w3.org/2021/04/xmldsig-more#"
)

var digestMethods = []struct {
	uri  string
	hash crypto.Hash
}{
	{xencNamespace + "sha256", crypto.SHA256},
	{more2001 + "sha384", crypto.SHA384},
	{xencNamespace + "sha512", crypto.SHA512},
	{more2001 + "sha224", crypto.SHA224},
	{more2007 + "sha3-256", crypto.SHA3_256},
	{more2007 + "sha3-384", crypto.SHA3_384},
	{more2007 + "sha3-512", crypto.SHA3_512},
	{Namespace + "sha1", crypto.SHA1},
	{more2001 + "md5", crypto.MD5},
}

func digestHash(uri string) (crypto.Hash, bool) {
	for _, d := range digestMethods {
		if d.uri == uri {
			return d.hash, true
		}
	}
	return 0, false
}

func digestURI(h crypto.Hash) string {
	for _, d := range digestMethods {
		if d.hash == h {
			return d.uri
		}
	}
	return ""
}

type signatureKind uint8

const (
	kindRSA signatureKind = iota + 1
	kindPSS
	kindECDSA
	kindEd25519
	kindEd448
)

// eddsa reports whether the scheme signs SignedInfo itself.
func (s scheme) eddsa() bool { return s.kind == kindEd25519 || s.kind == kindEd448 }

// rsaPSSParameters takes its parameters from an RSAPSSParams child (RFC 9231
// section 2.3.9).
const rsaPSSParameters = more2007 + "rsa-pss"

// scheme is a signature algorithm. salt is the PSS salt length.
type scheme struct {
	kind signatureKind
	hash crypto.Hash
	salt int
}

var signatureMethods = []struct {
	uri  string
	kind signatureKind
	hash crypto.Hash
}{
	{more2001 + "rsa-sha256", kindRSA, crypto.SHA256},
	{more2001 + "rsa-sha384", kindRSA, crypto.SHA384},
	{more2001 + "rsa-sha512", kindRSA, crypto.SHA512},
	{more2001 + "rsa-sha224", kindRSA, crypto.SHA224},
	{Namespace + "rsa-sha1", kindRSA, crypto.SHA1},
	{more2001 + "rsa-md5", kindRSA, crypto.MD5},
	{more2007 + "sha256-rsa-MGF1", kindPSS, crypto.SHA256},
	{more2007 + "sha384-rsa-MGF1", kindPSS, crypto.SHA384},
	{more2007 + "sha512-rsa-MGF1", kindPSS, crypto.SHA512},
	{more2007 + "sha224-rsa-MGF1", kindPSS, crypto.SHA224},
	{more2007 + "sha3-256-rsa-MGF1", kindPSS, crypto.SHA3_256},
	{more2007 + "sha3-384-rsa-MGF1", kindPSS, crypto.SHA3_384},
	{more2007 + "sha3-512-rsa-MGF1", kindPSS, crypto.SHA3_512},
	{more2007 + "sha1-rsa-MGF1", kindPSS, crypto.SHA1},
	{more2001 + "ecdsa-sha256", kindECDSA, crypto.SHA256},
	{more2001 + "ecdsa-sha384", kindECDSA, crypto.SHA384},
	{more2001 + "ecdsa-sha512", kindECDSA, crypto.SHA512},
	{more2001 + "ecdsa-sha224", kindECDSA, crypto.SHA224},
	{more2021 + "ecdsa-sha3-256", kindECDSA, crypto.SHA3_256},
	{more2021 + "ecdsa-sha3-384", kindECDSA, crypto.SHA3_384},
	{more2021 + "ecdsa-sha3-512", kindECDSA, crypto.SHA3_512},
	{more2001 + "ecdsa-sha1", kindECDSA, crypto.SHA1},
	// Ed25519 hashes with SHA-512 as part of the algorithm.
	{more2021 + "eddsa-ed25519", kindEd25519, crypto.SHA512},
	// Ed448 hashes with SHAKE256, which crypto.Hash has no value for.
	{more2021 + "eddsa-ed448", kindEd448, 0},
}
