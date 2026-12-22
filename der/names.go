package der

import (
	"crypto"
	"encoding/asn1"
	"slices"
	"strings"
)

// names lists identifiers under the names their defining documents give them.
var names = [...]struct{ name, oid string }{
	// RFC 5280 and RFC 6960.
	{"id-pe-authorityInfoAccess", "1.3.6.1.5.5.7.1.1"},
	{"id-pe-qcStatements", "1.3.6.1.5.5.7.1.3"},
	{"id-pe-subjectInfoAccess", "1.3.6.1.5.5.7.1.11"},
	{"id-ad-ocsp", "1.3.6.1.5.5.7.48.1"},
	{"id-ad-caIssuers", "1.3.6.1.5.5.7.48.2"},
	{"id-pkix-ocsp-basic", "1.3.6.1.5.5.7.48.1.1"},
	{"id-pkix-ocsp-nonce", "1.3.6.1.5.5.7.48.1.2"},
	{"id-pkix-ocsp-nocheck", "1.3.6.1.5.5.7.48.1.5"},
	{"id-ce-subjectKeyIdentifier", "2.5.29.14"},
	{"id-ce-keyUsage", "2.5.29.15"},
	{"id-ce-subjectAltName", "2.5.29.17"},
	{"id-ce-issuerAltName", "2.5.29.18"},
	{"id-ce-basicConstraints", "2.5.29.19"},
	{"id-ce-cRLNumber", "2.5.29.20"},
	{"id-ce-cRLReasons", "2.5.29.21"},
	{"id-ce-invalidityDate", "2.5.29.24"},
	{"id-ce-deltaCRLIndicator", "2.5.29.27"},
	{"id-ce-issuingDistributionPoint", "2.5.29.28"},
	{"id-ce-certificateIssuer", "2.5.29.29"},
	{"id-ce-nameConstraints", "2.5.29.30"},
	{"id-ce-cRLDistributionPoints", "2.5.29.31"},
	{"id-ce-certificatePolicies", "2.5.29.32"},
	{"anyPolicy", "2.5.29.32.0"},
	{"id-ce-policyMappings", "2.5.29.33"},
	{"id-ce-authorityKeyIdentifier", "2.5.29.35"},
	{"id-ce-policyConstraints", "2.5.29.36"},
	{"id-ce-extKeyUsage", "2.5.29.37"},
	{"anyExtendedKeyUsage", "2.5.29.37.0"},
	{"id-ce-freshestCRL", "2.5.29.46"},
	{"id-ce-inhibitAnyPolicy", "2.5.29.54"},
	{"id-kp-serverAuth", "1.3.6.1.5.5.7.3.1"},
	{"id-kp-clientAuth", "1.3.6.1.5.5.7.3.2"},
	{"id-kp-codeSigning", "1.3.6.1.5.5.7.3.3"},
	{"id-kp-emailProtection", "1.3.6.1.5.5.7.3.4"},
	{"id-kp-timeStamping", "1.3.6.1.5.5.7.3.8"},
	{"id-kp-OCSPSigning", "1.3.6.1.5.5.7.3.9"},
	// Name attributes (X.520, RFC 4519, PKCS #9).
	{"id-at-commonName", "2.5.4.3"},
	{"id-at-serialNumber", "2.5.4.5"},
	{"id-at-countryName", "2.5.4.6"},
	{"id-at-localityName", "2.5.4.7"},
	{"id-at-stateOrProvinceName", "2.5.4.8"},
	{"id-at-organizationName", "2.5.4.10"},
	{"id-at-organizationalUnitName", "2.5.4.11"},
	{"id-domainComponent", "0.9.2342.19200300.100.1.25"},
	{"id-emailAddress", "1.2.840.113549.1.9.1"},
	{"id-extensionReq", "1.2.840.113549.1.9.14"},
	// CMS (RFC 5652).
	{"id-data", "1.2.840.113549.1.7.1"},
	{"id-signedData", "1.2.840.113549.1.7.2"},
	{"id-envelopedData", "1.2.840.113549.1.7.3"},
	{"id-contentType", "1.2.840.113549.1.9.3"},
	{"id-messageDigest", "1.2.840.113549.1.9.4"},
	{"id-signingTime", "1.2.840.113549.1.9.5"},
	// Digests.
	{"id-sha1", "1.3.14.3.2.26"},
	{"id-sha256", "2.16.840.1.101.3.4.2.1"},
	{"id-sha384", "2.16.840.1.101.3.4.2.2"},
	{"id-sha512", "2.16.840.1.101.3.4.2.3"},
	{"id-sha224", "2.16.840.1.101.3.4.2.4"},
	{"id-sha3-256", "2.16.840.1.101.3.4.2.8"},
	{"id-sha3-384", "2.16.840.1.101.3.4.2.9"},
	{"id-sha3-512", "2.16.840.1.101.3.4.2.10"},
	{"id-shake128", "2.16.840.1.101.3.4.2.11"},
	{"id-shake256", "2.16.840.1.101.3.4.2.12"},
	// Keys and signatures (RFC 8017, RFC 5480, RFC 5758, RFC 8410).
	{"rsaEncryption", "1.2.840.113549.1.1.1"},
	{"sha1WithRSAEncryption", "1.2.840.113549.1.1.5"},
	{"id-RSAES-OAEP", "1.2.840.113549.1.1.7"},
	{"id-mgf1", "1.2.840.113549.1.1.8"},
	{"id-RSASSA-PSS", "1.2.840.113549.1.1.10"},
	{"sha256WithRSAEncryption", "1.2.840.113549.1.1.11"},
	{"sha384WithRSAEncryption", "1.2.840.113549.1.1.12"},
	{"sha512WithRSAEncryption", "1.2.840.113549.1.1.13"},
	{"id-ecPublicKey", "1.2.840.10045.2.1"},
	{"secp256r1", "1.2.840.10045.3.1.7"},
	{"secp384r1", "1.3.132.0.34"},
	{"secp521r1", "1.3.132.0.35"},
	{"ecdsa-with-SHA1", "1.2.840.10045.4.1"},
	{"ecdsa-with-SHA256", "1.2.840.10045.4.3.2"},
	{"ecdsa-with-SHA384", "1.2.840.10045.4.3.3"},
	{"ecdsa-with-SHA512", "1.2.840.10045.4.3.4"},
	{"id-X25519", "1.3.101.110"},
	{"id-X448", "1.3.101.111"},
	{"id-Ed25519", "1.3.101.112"},
	{"id-Ed448", "1.3.101.113"},
}

func parseDotted(s string) asn1.ObjectIdentifier {
	var oid asn1.ObjectIdentifier
	for _, part := range strings.Split(s, ".") {
		v := 0
		for _, c := range part {
			v = v*10 + int(c-'0')
		}
		oid = append(oid, v)
	}
	return oid
}

// OIDByName returns the identifier registered under the name its defining
// document gives it, such as "id-ce-keyUsage" or "id-sha256". Only identifiers
// common in certificates and CMS are known.
func OIDByName(name string) (asn1.ObjectIdentifier, bool) {
	for _, n := range names {
		if n.name == name {
			return parseDotted(n.oid), true
		}
	}
	return nil, false
}

// OIDName returns the name of an identifier known to [OIDByName].
func OIDName(oid asn1.ObjectIdentifier) (string, bool) {
	s := oid.String()
	for _, n := range names {
		if n.oid == s {
			return n.name, true
		}
	}
	return "", false
}

// Digest describes a hash function as messages identify it.
type Digest struct {
	// Name is the common lower-case name, such as "sha256".
	Name string
	OID  asn1.ObjectIdentifier
	// Size is the length of the digest in octets; for SHAKE256 the 64 that CMS
	// uses (RFC 8419 2.3).
	Size int
	// Hash is the standard library's name for the function, zero for SHAKE256,
	// which it has none for.
	Hash crypto.Hash
}

var digests = []Digest{
	{Name: "sha1", Size: 20, Hash: crypto.SHA1},
	{Name: "sha224", Size: 28, Hash: crypto.SHA224},
	{Name: "sha256", Size: 32, Hash: crypto.SHA256},
	{Name: "sha384", Size: 48, Hash: crypto.SHA384},
	{Name: "sha512", Size: 64, Hash: crypto.SHA512},
	{Name: "sha3-256", Size: 32, Hash: crypto.SHA3_256},
	{Name: "sha3-384", Size: 48, Hash: crypto.SHA3_384},
	{Name: "sha3-512", Size: 64, Hash: crypto.SHA3_512},
	{Name: "shake256", Size: 64},
}

func lookupDigest(match func(Digest) bool) (Digest, bool) {
	for _, d := range digests {
		d.OID, _ = OIDByName("id-" + d.Name)
		if match(d) {
			return d, true
		}
	}
	return Digest{}, false
}

// DigestByName returns the hash function with the given [Digest.Name]. Knowing
// a function says nothing about whether it is safe to accept.
func DigestByName(name string) (Digest, bool) {
	return lookupDigest(func(d Digest) bool { return d.Name == name })
}

// DigestByOID returns the hash function an identifier names.
func DigestByOID(oid asn1.ObjectIdentifier) (Digest, bool) {
	return lookupDigest(func(d Digest) bool { return slices.Equal(d.OID, oid) })
}
