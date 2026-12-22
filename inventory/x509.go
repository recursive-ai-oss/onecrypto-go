package inventory

import (
	"crypto/x509"
	"encoding/asn1"
	"slices"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

var (
	oidPSS        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidServerAuth = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidCodeSign   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}
	oidIPSecIKE   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 17}
)

// signatureUses describes a signature algorithm and the hash it names, with
// the size of the signing key when that is known.
func signatureUses(alg pkix.AlgorithmIdentifier, key *AlgorithmUse) []AlgorithmUse {
	out := byOID(alg.Algorithm, sig)
	out[0].Role = sig
	if alg.Algorithm.Equal(oidPSS) {
		// The hash is in the parameters (RFC 4055 3.1), SHA-1 by default.
		hash := "SHA-1"
		if e, err := decodeDER(alg.Parameters); err == nil {
			if fields, err := e.Children(); err == nil && len(fields) > 0 && fields[0].IsContext(0) {
				if inner, err := fields[0].Explicit(); err == nil {
					if h, err := pkix.ParseAlgorithmIdentifier(inner); err == nil {
						hash = byOID(h.Algorithm, hsh)[0].Name
					}
				}
			}
		}
		out = append(out, use(hash, hsh, "", 0, ""))
	}
	if key != nil {
		out[0].Bits, out[0].Curve = key.Bits, key.Curve
	}
	return out
}

func usageOfCertificate(c *pkix.Certificate) Usage {
	eku, _ := c.Extensions.ExtendedKeyUsage()
	has := func(id asn1.ObjectIdentifier) bool { return slices.ContainsFunc(eku, id.Equal) }
	ku, present, _ := c.KeyUsage()
	switch {
	case has(oidCodeSign):
		return Signing
	case has(oidServerAuth):
		return Web
	case has(oidIPSecIKE):
		return Network
	case present && ku&^(x509.KeyUsageKeyEncipherment|x509.KeyUsageDataEncipherment|x509.KeyUsageKeyAgreement|
		x509.KeyUsageEncipherOnly|x509.KeyUsageDecipherOnly) == 0:
		return Encryption
	}
	return General
}

func certificateAsset(location string, c *pkix.Certificate) Asset {
	key := keyUse(c.PublicKey)
	a := Asset{Kind: Certificate, Location: location, Name: c.Subject.String(), NotAfter: c.NotAfter,
		Usage: usageOfCertificate(c), Algorithms: []AlgorithmUse{key}}
	for _, u := range signatureUses(c.SignatureAlgorithm, nil) {
		// The signature over a self-signed certificate protects nothing: its
		// trust comes from being installed.
		if u.Role == hsh && c.SelfSigned() {
			continue
		}
		a.Algorithms = append(a.Algorithms, u)
	}
	if a.Usage == Encryption && key.Role == policy.RoleKey {
		a.Algorithms[0].Role = kex
	}
	return a
}
