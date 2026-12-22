package inventory

import (
	"bytes"
	"encoding/asn1"
	"errors"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

var (
	oidTSTInfo        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidTimeStampToken = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
	oidAuthEnveloped  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 23}
)

var errNotRead = errors.New("a kind of CMS message that is not read")

// cms reads a CMS message. level counts the time-stamps inside signatures.
func (s *scanner) cms(it *Item, data []byte, level int) error {
	ci, err := cms.ParseContentInfo(data, s.o.Limits)
	if err != nil {
		return err
	}
	switch {
	case ci.ContentType.Equal(cms.OIDSignedData):
		sd, err := cms.ParseSignedData(data, s.o.Limits)
		if err != nil {
			return err
		}
		s.signed(it, sd, level)
	case ci.ContentType.Equal(oidAuthEnveloped):
		ed, err := cms.ParseAuthEnvelopedData(data, s.o.Limits)
		if err != nil {
			return err
		}
		s.enveloped(it, ed.ContentEncryptionAlgorithm, ed.Recipients)
	case ci.ContentType.String() == "1.2.840.113549.1.7.3":
		ed, err := cms.ParseEnvelopedData(data, s.o.Limits)
		if err != nil {
			return err
		}
		s.enveloped(it, ed.ContentEncryptionAlgorithm, ed.Recipients)
	default:
		return errNotRead
	}
	return nil
}

func (s *scanner) enveloped(it *Item, content pkix.AlgorithmIdentifier, recipients []*cms.RecipientInfo) {
	a := Asset{Kind: EncryptedData, Usage: Encryption, Algorithms: byOID(content.Algorithm, cip)}
	seen := map[string]bool{}
	for _, r := range recipients {
		oid := r.KeyEncryptionAlgorithm.Algorithm.String()
		if seen[oid] {
			continue
		}
		seen[oid] = true
		var u AlgorithmUse
		switch r.Type {
		case cms.RecipientPassword:
			u = use("PBKDF2", hsh, oid, 0, "")
		case cms.RecipientKEK:
			u = byOID(r.KeyEncryptionAlgorithm.Algorithm, cip)[0]
		default:
			u = byOID(r.KeyEncryptionAlgorithm.Algorithm, kex)[0]
			if u.Role == policy.RoleKey {
				u.Role = pke
			}
		}
		a.Algorithms = append(a.Algorithms, u)
	}
	it.Add(a)
}

func (s *scanner) signed(it *Item, sd *cms.SignedData, level int) {
	ids := make([]string, len(sd.Certificates))
	for i, c := range sd.Certificates {
		if !s.count(it.Location) {
			return
		}
		ids[i] = it.Add(certificateAsset(it.Location, c))
	}
	kind := Signature
	if sd.ContentType.Equal(oidTSTInfo) {
		kind = Timestamp
	}
	for _, signer := range sd.Signers {
		if !s.count(it.Location) {
			return
		}
		a := Asset{Kind: kind}
		var key *AlgorithmUse
		for i, c := range sd.Certificates {
			same := signer.Issuer != nil && signer.SerialNumber != nil &&
				c.SerialNumber.Cmp(signer.SerialNumber) == 0 && bytes.Equal(c.Issuer.Raw, signer.Issuer.Raw)
			if id, ok := c.SubjectKeyID(); ok && signer.SubjectKeyID != nil {
				same = same || bytes.Equal(id, signer.SubjectKeyID)
			}
			if same {
				u := keyUse(c.PublicKey)
				key, a.Name, a.DependsOn = &u, c.Subject.String(), []string{ids[i]}
				break
			}
		}
		a.Algorithms = signatureUses(signer.SignatureAlgorithm, key)
		hash := byOID(signer.DigestAlgorithm.Algorithm, hsh)[0]
		if len(a.Algorithms) > 1 && a.Algorithms[1].Name == hash.Name {
			a.Algorithms[1] = hash
		} else {
			a.Algorithms = append(a.Algorithms, hash)
		}
		it.Add(a)
		if values, ok := signer.UnsignedAttribute(oidTimeStampToken); ok && level == 0 {
			for _, v := range values {
				if !s.count(it.Location) {
					return
				}
				if err := s.cms(it, v, level+1); err != nil {
					s.problem(it.Location, err)
				}
			}
		}
	}
	// What was signed may hold more: a message signed and then encrypted, or
	// certificates in a mail body.
	if kind == Signature && len(sd.Content) > 0 {
		it.Child("content", sd.Content)
	}
}
