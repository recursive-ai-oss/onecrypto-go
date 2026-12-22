package ades

// RFC 3161 time-stamp tokens.

import (
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/policy"
)

var (
	oidTSTInfo          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidExtendedKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
)

var imprintHashes = []struct {
	oid  asn1.ObjectIdentifier
	hash crypto.Hash
}{
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, crypto.SHA256},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}, crypto.SHA384},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}, crypto.SHA512},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}, crypto.SHA224},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 8}, crypto.SHA3_256},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 9}, crypto.SHA3_384},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 10}, crypto.SHA3_512},
	{asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}, crypto.SHA1},
}

// token is a time-stamp token whose signature verified under the certificate
// of signer. Whether that authority is to be trusted is a separate question.
type token struct {
	hash    crypto.Hash
	imprint []byte
	time    time.Time
	signer  *certificate
}

// covers reports whether the token was made over data.
func (t *token) covers(data []byte, p *policy.Policy, at time.Time) error {
	if err := p.Check(policy.HashAlgorithm(t.hash), policy.Verify, at).Err(); err != nil {
		return err
	}
	h := t.hash.New()
	h.Write(data)
	if subtle.ConstantTimeCompare(h.Sum(nil), t.imprint) != 1 {
		return tampered("the time-stamp is over other data")
	}
	return nil
}

const maxToken = 1 << 20

func (v *standardValidator) token(data []byte) (*token, error) {
	if len(data) > maxToken {
		return nil, limited("time-stamp token size")
	}
	sd, err := cms.ParseSignedData(data, v.opts.Policy.Limits)
	if err != nil {
		return nil, err
	}
	// RFC 3161 section 2.4.2: one signer, over a TSTInfo held in the token,
	// with its certificate bound by a signed attribute.
	if !sd.ContentType.Equal(oidTSTInfo) || sd.Detached || len(sd.Signers) != 1 {
		return nil, formatError("not a time-stamp token")
	}
	si := sd.Signers[0]
	_, v1 := si.SignedAttribute(cms.OIDAttributeSigningCertificate)
	_, v2 := si.SignedAttribute(cms.OIDAttributeSigningCertificateV2)
	if !v1 && !v2 {
		return nil, formatError("the time-stamp does not name its signing certificate")
	}
	opts := &cms.VerifyOptions{SignatureOnly: true, Policy: v.opts.Policy, Time: v.opts.Time}
	for _, c := range v.ev.certs {
		if c.x != nil {
			opts.Certificates = append(opts.Certificates, c.x)
		}
	}
	res, err := sd.Verify(opts)
	if err != nil {
		return nil, err
	}
	signer := res.Signers[0]
	if !signer.SignatureValid || signer.Certificate == nil {
		return nil, tampered("the time-stamp signature does not verify")
	}
	// RFC 3161 section 2.3: the certificate is for time-stamping alone, and
	// says so critically.
	x := signer.Certificate
	critical := false
	for _, e := range x.Extensions {
		if e.Id.Equal(oidExtendedKeyUsage) {
			critical = e.Critical
		}
	}
	if !critical || len(x.UnknownExtKeyUsage) != 0 || !slices.Equal(x.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}) {
		return nil, refused("the certificate of the time-stamp is not one of a time-stamping authority")
	}
	t, err := readTSTInfo(sd.Content)
	if err != nil {
		return nil, err
	}
	for _, c := range sd.Certificates {
		v.ev.addCertificate(c.Raw)
	}
	if t.signer = v.ev.addCertificate(x.Raw); t.signer == nil {
		t.signer = readCertificate(x.Raw)
	}
	if t.signer == nil {
		return nil, unsupported("certificate of the time-stamp not readable")
	}
	return t, nil
}

func readTSTInfo(data []byte) (*token, error) {
	bad := formatError("malformed TSTInfo")
	e, rest, err := der.Parse(data)
	if err != nil || len(rest) != 0 || !e.IsUniversal(der.TagSequence) {
		return nil, bad
	}
	f, err := e.Children()
	if err != nil || len(f) < 5 || !f[0].IsUniversal(der.TagInteger) || !f[2].IsUniversal(der.TagSequence) || !f[4].IsUniversal(der.TagGeneralizedTime) {
		return nil, bad
	}
	if version, err := f[0].Int64(); err != nil || version != 1 {
		return nil, bad
	}
	imprint, err := f[2].Children()
	if err != nil || len(imprint) != 2 || !imprint[1].IsUniversal(der.TagOctetString) {
		return nil, bad
	}
	algorithm, err := imprint[0].Children()
	if err != nil || len(algorithm) < 1 || len(algorithm) > 2 {
		return nil, bad
	}
	oid, err := algorithm[0].OID()
	if err != nil {
		return nil, bad
	}
	t := &token{}
	for _, h := range imprintHashes {
		if h.oid.Equal(oid) {
			t.hash = h.hash
		}
	}
	if t.hash == 0 || !t.hash.Available() {
		return nil, unsupported("time-stamp imprint algorithm")
	}
	if t.imprint, err = imprint[1].OctetString(); err != nil {
		return nil, bad
	}
	if t.time, err = f[4].Time(); err != nil {
		return nil, bad
	}
	for _, x := range f[5:] {
		// Extensions, [1]: none is understood, so a critical one is refused.
		if !x.IsContext(1) {
			continue
		}
		list, err := x.Children()
		if err != nil {
			return nil, bad
		}
		for _, ext := range list {
			parts, err := ext.Children()
			if err != nil || len(parts) < 2 {
				return nil, bad
			}
			if len(parts) == 3 {
				if critical, err := parts[1].Bool(); err != nil || critical {
					return nil, unsupported("critical time-stamp extension")
				}
			}
		}
	}
	return t, nil
}
