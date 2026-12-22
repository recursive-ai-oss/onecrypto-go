package pkix

import (
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"math/bits"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
)

// The functions of this file make extensions. Each sets the criticality RFC
// 5280 recommends; change the Critical field of the result where a profile asks
// otherwise.

func encode(what string, f func(*der.Builder) error) ([]byte, error) {
	var b der.Builder
	err := f(&b)
	if err != nil {
		return nil, err
	}
	raw, err := b.Bytes()
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkix: "+what+" cannot be encoded", err)
	}
	return raw, nil
}

func newExtension(id asn1.ObjectIdentifier, critical bool, what string, f func(*der.Builder) error) (Extension, error) {
	v, err := encode(what, f)
	if err != nil {
		return Extension{}, err
	}
	return Extension{ID: id, Critical: critical, Value: v}, nil
}

// writeNames writes GeneralNames under the tag.
func writeNames(b *der.Builder, class der.Class, tag uint32, names []GeneralName) error {
	if len(names) == 0 {
		return malformed("general names: empty")
	}
	var bad error
	b.Constructed(class, tag, func(b *der.Builder) {
		for _, n := range names {
			raw, err := n.Encode()
			if err != nil {
				bad = err
				return
			}
			b.Raw(raw)
		}
	})
	return bad
}

// writeNamedBits writes a BIT STRING of named bits under the tag, without
// trailing zero bits (X.690 11.2.2).
func writeNamedBits(b *der.Builder, class der.Class, tag uint32, flags uint32) {
	n := bits.Len32(flags)
	content := make([]byte, 1+(n+7)/8)
	content[0] = byte((8 - n%8) % 8)
	for i := range n {
		if flags&(1<<i) != 0 {
			content[1+i/8] |= 0x80 >> (i % 8)
		}
	}
	b.Primitive(class, tag, content)
}

// implicitInt writes a non-negative INTEGER under a context tag.
func implicitInt(b *der.Builder, tag uint32, v *big.Int) error {
	if v == nil || v.Sign() < 0 {
		return malformed("INTEGER")
	}
	c := v.Bytes()
	if len(c) == 0 || c[0]&0x80 != 0 {
		c = append([]byte{0}, c...)
	}
	b.Primitive(der.ClassContext, tag, c)
	return nil
}

// Extension encodes the basic constraints, critical as RFC 5280 4.2.1.9 has it
// for certification authorities.
func (c BasicConstraints) Extension() (Extension, error) {
	return newExtension(oidBasicConstraints, true, "basic constraints", func(b *der.Builder) error {
		if c.PathLen != nil && (!c.CA || *c.PathLen < 0) {
			return malformed("basic constraints: path length")
		}
		b.Sequence(func(b *der.Builder) {
			if c.CA {
				b.Bool(true)
			}
			if c.PathLen != nil {
				b.Int64(int64(*c.PathLen))
			}
		})
		return nil
	})
}

// KeyUsageExtension encodes a key usage, which must have a bit set.
func KeyUsageExtension(usage x509.KeyUsage) (Extension, error) {
	return newExtension(oidKeyUsage, true, "key usage", func(b *der.Builder) error {
		if usage <= 0 || usage > 0x1ff {
			return malformed("key usage")
		}
		writeNamedBits(b, der.ClassUniversal, der.TagBitString, uint32(usage))
		return nil
	})
}

func oidList(id asn1.ObjectIdentifier, what string, list []asn1.ObjectIdentifier) (Extension, error) {
	return newExtension(id, false, what, func(b *der.Builder) error {
		if len(list) == 0 {
			return malformed(what + ": empty")
		}
		b.Sequence(func(b *der.Builder) {
			for _, o := range list {
				b.OID(o)
			}
		})
		return nil
	})
}

// ExtendedKeyUsageExtension encodes a list of key purposes.
func ExtendedKeyUsageExtension(purposes []asn1.ObjectIdentifier) (Extension, error) {
	return oidList(oidExtKeyUsage, "extended key usage", purposes)
}

func namesExtension(id asn1.ObjectIdentifier, what string, names []GeneralName) (Extension, error) {
	return newExtension(id, false, what, func(b *der.Builder) error {
		return writeNames(b, der.ClassUniversal, der.TagSequence, names)
	})
}

// SubjectAltNameExtension encodes subject alternative names. Make it critical
// when the subject name is empty (RFC 5280 4.2.1.6).
func SubjectAltNameExtension(names []GeneralName) (Extension, error) {
	return namesExtension(oidSubjectAltName, "subject alternative name", names)
}

// IssuerAltNameExtension encodes issuer alternative names.
func IssuerAltNameExtension(names []GeneralName) (Extension, error) {
	return namesExtension(oidIssuerAltName, "issuer alternative name", names)
}

// CertificateIssuerExtension encodes the certificate issuer of an indirect
// revocation list's entry.
func CertificateIssuerExtension(names []GeneralName) (Extension, error) {
	x, err := namesExtension(oidCertificateIssuer, "certificate issuer", names)
	x.Critical = true
	return x, err
}

func octetsExtension(id asn1.ObjectIdentifier, what string, v []byte) (Extension, error) {
	return newExtension(id, false, what, func(b *der.Builder) error {
		if len(v) == 0 {
			return malformed(what + ": empty")
		}
		b.OctetString(v)
		return nil
	})
}

// SubjectKeyIDExtension encodes a subject key identifier.
func SubjectKeyIDExtension(id []byte) (Extension, error) {
	return octetsExtension(oidSubjectKeyID, "subject key identifier", id)
}

// NonceExtension encodes an OCSP nonce (RFC 9654).
func NonceExtension(nonce []byte) (Extension, error) {
	return octetsExtension(oidOCSPNonce, "nonce", nonce)
}

// OCSPNoCheckExtension encodes id-pkix-ocsp-nocheck.
func OCSPNoCheckExtension() Extension {
	return Extension{ID: oidOCSPNoCheck, Value: []byte{5, 0}}
}

// Extension encodes the authority key identifier.
func (a AuthorityKeyID) Extension() (Extension, error) {
	return newExtension(oidAuthorityKeyID, false, "authority key identifier", func(b *der.Builder) (err error) {
		if (a.Issuer == nil) != (a.SerialNumber == nil) {
			return malformed("authority key identifier")
		}
		b.Sequence(func(b *der.Builder) {
			if a.KeyID != nil {
				b.Primitive(der.ClassContext, 0, a.KeyID)
			}
			if a.Issuer != nil {
				if err = writeNames(b, der.ClassContext, 1, a.Issuer); err == nil {
					err = implicitInt(b, 2, a.SerialNumber)
				}
			}
		})
		return err
	})
}

// Extension encodes the name constraints, critical as RFC 5280 4.2.1.10 has
// it.
func (n NameConstraints) Extension() (Extension, error) {
	const what = "name constraints"
	return newExtension(oidNameConstraints, true, what, func(b *der.Builder) (err error) {
		if len(n.Permitted) == 0 && len(n.Excluded) == 0 {
			return malformed(what + ": empty")
		}
		b.Sequence(func(b *der.Builder) {
			for tag, list := range [][]GeneralSubtree{n.Permitted, n.Excluded} {
				if len(list) == 0 {
					continue
				}
				b.Constructed(der.ClassContext, uint32(tag), func(b *der.Builder) {
					for _, s := range list {
						raw, e := s.Base.Encode()
						if e != nil {
							err = e
							return
						}
						b.Sequence(func(b *der.Builder) {
							b.Raw(raw)
							if s.Minimum != 0 {
								err = implicitInt(b, 0, big.NewInt(int64(s.Minimum)))
							}
							if s.Maximum != nil {
								err = implicitInt(b, 1, big.NewInt(int64(*s.Maximum)))
							}
						})
					}
				})
			}
		})
		return err
	})
}

// PoliciesExtension encodes certificate policies.
func PoliciesExtension(policies []PolicyInformation) (Extension, error) {
	const what = "certificate policies"
	return newExtension(oidCertificatePolicies, false, what, func(b *der.Builder) (err error) {
		if len(policies) == 0 {
			return malformed(what + ": empty")
		}
		b.Sequence(func(b *der.Builder) {
			for _, p := range policies {
				b.Sequence(func(b *der.Builder) {
					b.OID(p.ID)
					if len(p.Qualifiers) == 0 {
						return
					}
					b.Sequence(func(b *der.Builder) {
						for _, q := range p.Qualifiers {
							if _, e := parseOptions.Decode(q.Value); e != nil {
								err = derError(what, e)
							}
							b.Sequence(func(b *der.Builder) {
								b.OID(q.ID)
								b.Raw(q.Value)
							})
						}
					})
				})
			}
		})
		return err
	})
}

// PolicyMappingsExtension encodes policy mappings.
func PolicyMappingsExtension(mappings []PolicyMapping) (Extension, error) {
	const what = "policy mappings"
	return newExtension(oidPolicyMappings, true, what, func(b *der.Builder) error {
		if len(mappings) == 0 {
			return malformed(what + ": empty")
		}
		b.Sequence(func(b *der.Builder) {
			for _, m := range mappings {
				b.Sequence(func(b *der.Builder) {
					b.OID(m.IssuerDomain)
					b.OID(m.SubjectDomain)
				})
			}
		})
		return nil
	})
}

// Extension encodes the policy constraints, critical as RFC 5280 4.2.1.11 has
// it.
func (c PolicyConstraints) Extension() (Extension, error) {
	const what = "policy constraints"
	return newExtension(oidPolicyConstraints, true, what, func(b *der.Builder) (err error) {
		if c.RequireExplicitPolicy == nil && c.InhibitPolicyMapping == nil {
			return malformed(what + ": empty")
		}
		b.Sequence(func(b *der.Builder) {
			for tag, v := range []*int{c.RequireExplicitPolicy, c.InhibitPolicyMapping} {
				if v != nil && err == nil {
					err = implicitInt(b, uint32(tag), big.NewInt(int64(*v)))
				}
			}
		})
		return err
	})
}

func numberExtension(id asn1.ObjectIdentifier, critical bool, what string, v *big.Int) (Extension, error) {
	return newExtension(id, critical, what, func(b *der.Builder) error {
		// RFC 5280 5.2.3: non-negative and at most 20 octets.
		if v == nil || v.Sign() < 0 || v.BitLen() > 159 {
			return malformed(what)
		}
		b.BigInt(v)
		return nil
	})
}

// InhibitAnyPolicyExtension encodes the inhibit anyPolicy extension.
func InhibitAnyPolicyExtension(skip int) (Extension, error) {
	return numberExtension(oidInhibitAnyPolicy, true, "inhibit anyPolicy", big.NewInt(int64(skip)))
}

// CRLNumberExtension encodes a CRL number.
func CRLNumberExtension(n *big.Int) (Extension, error) {
	return numberExtension(oidCRLNumber, false, "CRL number", n)
}

// DeltaCRLIndicatorExtension encodes the number of a delta list's base.
func DeltaCRLIndicatorExtension(base *big.Int) (Extension, error) {
	return numberExtension(oidDeltaCRLIndicator, true, "delta CRL indicator", base)
}

// ReasonCodeExtension encodes the reason of a revocation.
func ReasonCodeExtension(r RevocationReason) (Extension, error) {
	return newExtension(oidReasonCode, false, "reason code", func(b *der.Builder) error {
		if r < 0 || int(r) >= len(reasonNames) || reasonNames[r] == "" {
			return malformed("reason code")
		}
		b.Primitive(der.ClassUniversal, der.TagEnumerated, []byte{byte(r)})
		return nil
	})
}

func writeGeneralizedTime(b *der.Builder, class der.Class, tag uint32, t time.Time) error {
	t = t.UTC()
	if t.Year() < 0 || t.Year() > 9999 {
		return malformed("time")
	}
	b.Primitive(class, tag, []byte(t.Format("20060102150405Z")))
	return nil
}

// InvalidityDateExtension encodes the date a key is believed to have been
// compromised.
func InvalidityDateExtension(t time.Time) (Extension, error) {
	return newExtension(oidInvalidityDate, false, "invalidity date", func(b *der.Builder) error {
		return writeGeneralizedTime(b, der.ClassUniversal, der.TagGeneralizedTime, t)
	})
}

func accessExtension(id asn1.ObjectIdentifier, what string, list []AccessDescription) (Extension, error) {
	return newExtension(id, false, what, func(b *der.Builder) (err error) {
		if len(list) == 0 {
			return malformed(what + ": empty")
		}
		b.Sequence(func(b *der.Builder) {
			for _, a := range list {
				raw, e := a.Location.Encode()
				if e != nil {
					err = e
					return
				}
				b.Sequence(func(b *der.Builder) {
					b.OID(a.Method)
					b.Raw(raw)
				})
			}
		})
		return err
	})
}

// AuthorityInfoAccessExtension encodes where to find the issuer's certificate
// and OCSP responder.
func AuthorityInfoAccessExtension(list []AccessDescription) (Extension, error) {
	return accessExtension(oidAuthorityInfoAccess, "authority information access", list)
}

// SubjectInfoAccessExtension encodes the subject information access.
func SubjectInfoAccessExtension(list []AccessDescription) (Extension, error) {
	return accessExtension(oidSubjectInfoAccess, "subject information access", list)
}

// writeDistributionPointName writes the explicit [0] of a distribution point,
// if it has a name.
func writeDistributionPointName(b *der.Builder, full []GeneralName, relative RDN) (err error) {
	switch {
	case full != nil && relative != nil:
		return malformed("distribution point: two names")
	case full != nil:
		b.Explicit(0, func(b *der.Builder) { err = writeNames(b, der.ClassContext, 0, full) })
	case relative != nil:
		b.Explicit(0, func(b *der.Builder) {
			b.SetOf(der.ClassContext, 1, func(b *der.Builder) {
				for _, a := range relative {
					b.Sequence(func(b *der.Builder) {
						b.OID(a.Type)
						b.Raw(a.Value)
					})
				}
			})
		})
	}
	return err
}

func pointsExtension(id asn1.ObjectIdentifier, what string, points []DistributionPoint) (Extension, error) {
	return newExtension(id, false, what, func(b *der.Builder) (err error) {
		if len(points) == 0 {
			return malformed(what + ": empty")
		}
		b.Sequence(func(b *der.Builder) {
			for _, p := range points {
				b.Sequence(func(b *der.Builder) {
					if e := writeDistributionPointName(b, p.FullName, p.RelativeName); e != nil {
						err = e
					}
					if p.HasReasons {
						writeNamedBits(b, der.ClassContext, 1, uint32(p.Reasons))
					}
					if p.CRLIssuer != nil {
						if e := writeNames(b, der.ClassContext, 2, p.CRLIssuer); e != nil {
							err = e
						}
					} else if p.FullName == nil && p.RelativeName == nil {
						err = malformed(what + ": point without a name")
					}
				})
			}
		})
		return err
	})
}

// CRLDistributionPointsExtension encodes CRL distribution points.
func CRLDistributionPointsExtension(points []DistributionPoint) (Extension, error) {
	return pointsExtension(oidCRLDistributionPoints, "CRL distribution points", points)
}

// FreshestCRLExtension encodes where to find delta lists.
func FreshestCRLExtension(points []DistributionPoint) (Extension, error) {
	return pointsExtension(oidFreshestCRL, "freshest CRL", points)
}

// Extension encodes the issuing distribution point of a revocation list,
// critical as RFC 5280 5.2.5 has it.
func (p IssuingDistributionPoint) Extension() (Extension, error) {
	return newExtension(oidIssuingDistributionPoint, true, "issuing distribution point", func(b *der.Builder) (err error) {
		flag := func(b *der.Builder, tag uint32, v bool) {
			if v {
				b.Primitive(der.ClassContext, tag, []byte{0xff})
			}
		}
		b.Sequence(func(b *der.Builder) {
			err = writeDistributionPointName(b, p.FullName, p.RelativeName)
			flag(b, 1, p.OnlyUserCerts)
			flag(b, 2, p.OnlyCACerts)
			if p.HasReasons {
				writeNamedBits(b, der.ClassContext, 3, uint32(p.OnlySomeReasons))
			}
			flag(b, 4, p.Indirect)
			flag(b, 5, p.OnlyAttributeCerts)
		})
		return err
	})
}

// QCStatementsExtension encodes qualified certificate statements.
func QCStatementsExtension(statements []QCStatement) (Extension, error) {
	const what = "QC statements"
	return newExtension(oidQCStatements, false, what, func(b *der.Builder) (err error) {
		if len(statements) == 0 {
			return malformed(what + ": empty")
		}
		b.Sequence(func(b *der.Builder) {
			for _, s := range statements {
				b.Sequence(func(b *der.Builder) {
					b.OID(s.ID)
					if s.Info != nil {
						if _, e := parseOptions.Decode(s.Info); e != nil {
							err = derError(what, e)
						}
						b.Raw(s.Info)
					}
				})
			}
		})
		return err
	})
}

// writeExtensions writes a SEQUENCE OF Extension, refusing a repeated one.
func writeExtensions(b *der.Builder, list Extensions) error {
	if d := list.Duplicates(); len(d) != 0 {
		return malformed("extensions: " + d[0].String() + " occurs twice")
	}
	b.Sequence(func(b *der.Builder) {
		for _, x := range list {
			b.Sequence(func(b *der.Builder) {
				b.OID(x.ID)
				if x.Critical {
					b.Bool(true)
				}
				b.OctetString(x.Value)
			})
		}
	})
	return nil
}
