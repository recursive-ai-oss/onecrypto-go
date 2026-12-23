package sigstore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

var (
	oidCodeSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}
	// oidSCTList is the embedded certificate timestamps (RFC 6962 3.3).
	oidSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	// The Fulcio extensions: the OIDC issuer, first as bare text and then as a
	// UTF8String, and a user name carried as an otherName.
	oidIssuerV1  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidOtherName = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 7}
	oidIssuerV2  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
)

const maxSCTs = 16

// identities returns the signer names and the OIDC issuer of a signing
// certificate.
func identities(c *pkix.Certificate) (subjects []string, issuer string, err error) {
	names, err := c.Extensions.SubjectAltNames()
	if err != nil {
		return nil, "", err
	}
	for _, n := range names {
		switch {
		case n.Kind == pkix.RFC822Name || n.Kind == pkix.URIName:
			subjects = append(subjects, n.Text)
		case n.Kind == pkix.OtherName && n.OID.Equal(oidOtherName):
			s, err := utf8Value(n.Value)
			if err != nil {
				return nil, "", err
			}
			subjects = append(subjects, s)
		}
	}
	v1, has1 := c.Extension(oidIssuerV1)
	v2, has2 := c.Extension(oidIssuerV2)
	if has1 {
		issuer = string(v1.Value)
	}
	if has2 {
		s, err := utf8Value(v2.Value)
		if err != nil || has1 && s != issuer {
			return nil, "", malformed("issuer extension")
		}
		issuer = s
	}
	return subjects, issuer, nil
}

func utf8Value(data []byte) (string, error) {
	e, rest, err := der.Parse(data)
	if err != nil || len(rest) != 0 || !e.IsUniversal(der.TagUTF8String) {
		return "", malformed("certificate text value")
	}
	return e.Text()
}

// signingPath validates the signing certificate to an authority of the trusted
// root at every verified time, and returns its issuer.
func signingPath(leaf *pkix.Certificate, extra []*pkix.Certificate, root *TrustedRoot, times []VerifiedTime, p *policy.Policy) (*pkix.Certificate, error) {
	refused := func(why string) error { return errs.New(errs.ErrPolicy, "sigstore: "+why) }
	// A root in the bundle is a sign of a signer that does not know what it is
	// for; the format forbids it.
	for _, c := range append([]*pkix.Certificate{leaf}, extra...) {
		if c.SelfSigned() {
			return nil, refused("the bundle carries a root certificate")
		}
	}
	purposes, err := leaf.Extensions.ExtendedKeyUsage()
	if err != nil || !slices.ContainsFunc(purposes, oidCodeSigning.Equal) {
		return nil, refused("the certificate is not for code signing")
	}
	if usage, present, err := leaf.KeyUsage(); err != nil || !present || usage&x509.KeyUsageDigitalSignature == 0 || usage&x509.KeyUsageCertSign != 0 {
		return nil, refused("the certificate's key usage is not that of a signer")
	}
	var last error = refused("no certificate authority of the trusted root was valid at the signing time")
authorities:
	for _, a := range root.CertificateAuthorities {
		for _, t := range times {
			if !within(t.Time, a.ValidFrom, a.ValidUntil) {
				continue authorities
			}
		}
		chain, err := parseCertificates(a.Certificates)
		if err != nil || len(chain) == 0 {
			last = malformed("certificate authority in the trusted root")
			continue
		}
		var issuer *pkix.Certificate
		valid := true
		for _, t := range times {
			report, err := validate.Validate(leaf, &validate.Options{
				Anchors:       validate.Anchors(chain[len(chain)-1]),
				Intermediates: slices.Concat(chain[:len(chain)-1], extra),
				Time:          t.Time,
				ExtKeyUsage:   oidCodeSigning,
				Policy:        p,
				// Sigstore certificates live for minutes and have no
				// revocation data; the logs take its place.
				Revocation: validate.RequireNone,
			})
			if report == nil || report.Verdict != validate.Valid || len(report.Chain) < 2 {
				if err == nil {
					err = refused("no valid path")
				}
				last, valid = errs.New(errs.ErrPolicy, "sigstore: "+err.Error()), false
				break
			}
			issuer = report.Chain[1].Certificate
		}
		if valid && issuer != nil {
			return issuer, nil
		}
	}
	return nil, last
}

func parseCertificates(list [][]byte) ([]*pkix.Certificate, error) {
	var out []*pkix.Certificate
	for _, b := range list {
		c, err := pkix.ParseCertificate(b, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// precertificate returns the TBSCertificate as the certificate transparency
// log signed it: without the list of timestamps, every other octet as issued
// (RFC 6962 3.2).
func precertificate(tbs []byte) ([]byte, error) {
	bad := malformed("certificate")
	outer, rest, err := der.Parse(tbs)
	if err != nil || len(rest) != 0 {
		return nil, bad
	}
	fields, err := outer.Children()
	if err != nil {
		return nil, bad
	}
	wrap := func(class der.Class, tag uint32, content []byte) []byte {
		return append(der.AppendHeader(nil, class, tag, true, len(content)), content...)
	}
	var body []byte
	for _, f := range fields {
		if !f.IsContext(3) {
			body = append(body, f.Raw...)
			continue
		}
		list, err := f.Explicit()
		if err != nil {
			return nil, bad
		}
		extensions, err := list.Children()
		if err != nil {
			return nil, bad
		}
		var kept []byte
		for _, x := range extensions {
			parts, err := x.Children()
			if err != nil || len(parts) == 0 {
				return nil, bad
			}
			id, err := parts[0].OID()
			if err != nil {
				return nil, bad
			}
			if !id.Equal(oidSCTList) {
				kept = append(kept, x.Raw...)
			}
		}
		body = append(body, wrap(der.ClassContext, 3, wrap(der.ClassUniversal, der.TagSequence, kept))...)
	}
	return wrap(der.ClassUniversal, der.TagSequence, body), nil
}

// certificateTimestamp is a SignedCertificateTimestamp (RFC 6962 3.2).
type certificateTimestamp struct {
	logID         []byte
	millis        uint64
	extensions    []byte
	hash, keyType byte
	signature     []byte
}

// parseSCTList reads the content of the extension: an octet string holding a
// TLS-encoded list.
func parseSCTList(value []byte) ([]certificateTimestamp, error) {
	bad := malformed("certificate timestamp list")
	e, rest, err := der.Parse(value)
	if err != nil || len(rest) != 0 || !e.IsUniversal(der.TagOctetString) || e.Constructed {
		return nil, bad
	}
	data := e.Content
	vector := func(from *[]byte) ([]byte, bool) {
		b := *from
		if len(b) < 2 || len(b)-2 < int(binary.BigEndian.Uint16(b)) {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(b))
		*from = b[2+n:]
		return b[2 : 2+n], true
	}
	list, ok := vector(&data)
	if !ok || len(data) != 0 {
		return nil, bad
	}
	var out []certificateTimestamp
	for len(list) > 0 {
		s, ok := vector(&list)
		// Version 1, log ID, timestamp.
		if !ok || len(s) < 1+32+8 {
			return nil, bad
		}
		if len(out) == maxSCTs {
			return nil, overLimit("certificate timestamps")
		}
		if s[0] != 0 {
			continue // a later version, which cannot be judged
		}
		t := certificateTimestamp{logID: s[1:33], millis: binary.BigEndian.Uint64(s[33:41])}
		s = s[41:]
		if t.extensions, ok = vector(&s); !ok || len(s) < 2 {
			return nil, bad
		}
		t.hash, t.keyType, s = s[0], s[1], s[2:]
		if t.signature, ok = vector(&s); !ok || len(s) != 0 {
			return nil, bad
		}
		out = append(out, t)
	}
	return out, nil
}

// verifyCertificateTimestamp requires one embedded timestamp by a log of the
// trusted root, made while the log's key was valid.
func verifyCertificateTimestamp(leaf, issuer *pkix.Certificate, root *TrustedRoot, p *policy.Policy) error {
	ext, ok := leaf.Extension(oidSCTList)
	if !ok {
		return errs.New(errs.ErrPolicy, "sigstore: the certificate has no certificate timestamp")
	}
	list, err := parseSCTList(ext.Value)
	if err != nil {
		return err
	}
	tbs, err := precertificate(leaf.RawTBS)
	if err != nil {
		return err
	}
	if len(tbs) >= 1<<24 {
		return overLimit("certificate")
	}
	issuerHash := sha256.Sum256(issuer.PublicKey.Raw)
	result := errs.New(errs.ErrPolicy, "sigstore: no certificate timestamp is from a trusted log with a key valid at its time")
	for _, s := range list {
		// version v1, signature type certificate_timestamp, timestamp, entry
		// type precert_entry, issuer key hash, TBSCertificate, extensions.
		data := []byte{0, 0}
		data = binary.BigEndian.AppendUint64(data, s.millis)
		data = append(data, 0, 1)
		data = append(data, issuerHash[:]...)
		data = append(data, byte(len(tbs)>>16), byte(len(tbs)>>8), byte(len(tbs)))
		data = append(data, tbs...)
		data = binary.BigEndian.AppendUint16(data, uint16(len(s.extensions)))
		data = append(data, s.extensions...)
		at := time.UnixMilli(int64(s.millis))
		for _, k := range root.CTLogs {
			if !bytes.Equal(k.ID, s.logID) || s.millis > 1<<62 || !within(at, k.ValidFrom, k.ValidUntil) {
				continue
			}
			if err := verifyTLSSignature(k, s, data, p, at); err != nil {
				result = err
				continue
			}
			return nil
		}
	}
	return result
}

// verifyTLSSignature checks an RFC 5246 digitally-signed value.
func verifyTLSSignature(k LogKey, s certificateTimestamp, data []byte, p *policy.Policy, at time.Time) error {
	key, err := x509.ParsePKIXPublicKey(k.Key)
	if k.KeyDetails == "PKCS1_RSA_PKCS1V5" {
		key, err = x509.ParsePKCS1PublicKey(k.Key)
	}
	if err != nil || !keyFits(key, k.KeyDetails) {
		return unsupported("certificate transparency log key")
	}
	if err := p.CheckKey(key, policy.UseVerify, at).Err(); err != nil {
		return err
	}
	hash := map[byte]crypto.Hash{4: crypto.SHA256, 5: crypto.SHA384, 6: crypto.SHA512}[s.hash]
	if hash == 0 {
		return unsupported("certificate timestamp hash")
	}
	digest := hashOf(hash, data)
	switch key := key.(type) {
	case *ecdsa.PublicKey:
		if s.keyType == 3 && ecdsa.VerifyASN1(key, digest, s.signature) {
			return nil
		}
	case *rsa.PublicKey:
		if s.keyType == 1 && rsa.VerifyPKCS1v15(key, hash, digest, s.signature) == nil {
			return nil
		}
	default:
		return unsupported("certificate transparency log key")
	}
	return errs.New(errs.ErrTampered, "sigstore: the certificate timestamp's signature does not verify")
}
