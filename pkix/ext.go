package pkix

import (
	"crypto/x509"
	"encoding/asn1"
	"math"
	"math/big"
	"slices"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/der"
)

// Extensions is a list of extensions in the order of the encoding.
//
// The typed methods read one extension. They return the zero value (nil for
// pointers and slices) and no error when the list does not hold it, and an
// error matching onecrypto.ErrFormat or onecrypto.ErrLimit when its value
// cannot be read. A malformed value does not stop the certificate or list
// around it from being parsed; the caller decides what it means. When an
// extension occurs twice, which only [ParseOptions.KeepDuplicateExtensions]
// lets through, the first one is read.
type Extensions []Extension

// Find returns the first extension with the identifier.
func (x Extensions) Find(id asn1.ObjectIdentifier) (Extension, bool) {
	for _, e := range x {
		if e.ID.Equal(id) {
			return e, true
		}
	}
	return Extension{}, false
}

// Duplicates returns the identifiers that occur more than once.
func (x Extensions) Duplicates() []asn1.ObjectIdentifier {
	// A certificate has few extensions: comparing them allocates nothing.
	if len(x) <= 32 {
		var out []asn1.ObjectIdentifier
		for i, e := range x {
			before := 0
			for _, p := range x[:i] {
				if p.ID.Equal(e.ID) {
					before++
				}
			}
			if before == 1 {
				out = append(out, e.ID)
			}
		}
		return out
	}
	count := make(map[string]int, len(x))
	var out []asn1.ObjectIdentifier
	for _, e := range x {
		key := e.ID.String()
		if count[key]++; count[key] == 2 {
			out = append(out, e.ID)
		}
	}
	return out
}

// The extensions with a typed reader here.
var knownExtensions = []asn1.ObjectIdentifier{
	oidSubjectKeyID, oidKeyUsage, oidSubjectAltName, oidIssuerAltName, oidBasicConstraints,
	oidCRLNumber, oidReasonCode, oidInvalidityDate, oidDeltaCRLIndicator, oidIssuingDistributionPoint,
	oidCertificateIssuer, oidNameConstraints, oidCRLDistributionPoints, oidCertificatePolicies,
	oidPolicyMappings, oidAuthorityKeyID, oidPolicyConstraints, oidExtKeyUsage, oidFreshestCRL,
	oidInhibitAnyPolicy, oidAuthorityInfoAccess, oidQCStatements, oidSubjectInfoAccess,
	oidOCSPNonce, oidOCSPNoCheck,
}

// UnknownCritical returns the identifiers of the critical extensions this
// package has no typed reader for. RFC 5280 4.2 requires a system that relies
// on the data to reject it unless it processes every critical extension, so a
// caller must either handle each one listed or refuse.
func (x Extensions) UnknownCritical() []asn1.ObjectIdentifier {
	var out []asn1.ObjectIdentifier
	for _, e := range x {
		if e.Critical && !slices.ContainsFunc(knownExtensions, e.ID.Equal) {
			out = append(out, e.ID)
		}
	}
	return out
}

// value decodes the value of one extension. ok is false when it is absent.
func (x Extensions) value(id asn1.ObjectIdentifier, what string) (e der.Element, ok bool, err error) {
	ext, ok := x.Find(id)
	if !ok {
		return e, false, nil
	}
	e, err = decode(ext.Value, what)
	return e, true, err
}

// list reads an extension that is a non-empty SEQUENCE OF.
func (x Extensions) list(id asn1.ObjectIdentifier, what string) ([]der.Element, error) {
	e, ok, err := x.value(id, what)
	if !ok || err != nil {
		return nil, err
	}
	return sequence(e, 1, maxListEntries, what)
}

// smallInt reads a non-negative INTEGER, under any tag.
func smallInt(e der.Element, what string) (int, error) {
	n, err := e.Int64()
	if err != nil || n < 0 || n > math.MaxInt32 {
		return 0, malformed(what)
	}
	return int(n), nil
}

// BasicConstraints is RFC 5280 4.2.1.9.
type BasicConstraints struct {
	CA bool
	// PathLen is the pathLenConstraint, nil when there is none.
	PathLen *int
}

// BasicConstraints reads the basic constraints extension.
func (x Extensions) BasicConstraints() (*BasicConstraints, error) {
	const what = "basic constraints"
	e, ok, err := x.value(oidBasicConstraints, what)
	if !ok || err != nil {
		return nil, err
	}
	f, err := sequence(e, 0, 2, what)
	if err != nil {
		return nil, err
	}
	out := &BasicConstraints{}
	if len(f) > 0 && f[0].IsUniversal(der.TagBoolean) {
		if out.CA, err = f[0].Bool(); err != nil {
			return nil, malformed(what)
		}
		f = f[1:]
	}
	if len(f) > 0 && f[0].IsUniversal(der.TagInteger) {
		n, err := smallInt(f[0], what)
		if err != nil {
			return nil, err
		}
		out.PathLen, f = &n, f[1:]
	}
	if len(f) != 0 {
		return nil, malformed(what)
	}
	return out, nil
}

// KeyUsage reads the key usage extension (RFC 5280 4.2.1.3). present is false
// when there is none, in which case no use is excluded.
func (x Extensions) KeyUsage() (usage x509.KeyUsage, present bool, err error) {
	const what = "key usage extension"
	e, ok, err := x.value(oidKeyUsage, what)
	if !ok || err != nil {
		return 0, ok, err
	}
	bits, err := namedBits(e, what)
	// Nine bits, digitalSignature first.
	return x509.KeyUsage(bits & 0x1ff), true, err
}

// namedBits reads a BIT STRING of named bits, under any tag: bit n of the
// result is bit n of the string.
func namedBits(e der.Element, what string) (uint32, error) {
	if e.Class == der.ClassUniversal && e.Tag != der.TagBitString {
		return 0, malformed(what)
	}
	bits, _, err := e.BitString()
	if err != nil {
		return 0, malformed(what)
	}
	var out uint32
	for i := 0; i < 32 && i/8 < len(bits); i++ {
		if bits[i/8]&(0x80>>(i%8)) != 0 {
			out |= 1 << i
		}
	}
	return out, nil
}

// ExtendedKeyUsage reads the extended key usage extension (RFC 5280 4.2.1.12).
func (x Extensions) ExtendedKeyUsage() ([]asn1.ObjectIdentifier, error) {
	const what = "extended key usage"
	list, err := x.list(oidExtKeyUsage, what)
	if list == nil || err != nil {
		return nil, err
	}
	out := make([]asn1.ObjectIdentifier, len(list))
	for i, item := range list {
		if out[i], err = oidOf(item); err != nil {
			return nil, malformed(what)
		}
	}
	return out, nil
}

func (x Extensions) generalNames(id asn1.ObjectIdentifier, what string) ([]GeneralName, error) {
	e, ok, err := x.value(id, what)
	if !ok || err != nil {
		return nil, err
	}
	if !e.IsUniversal(der.TagSequence) {
		return nil, malformed(what)
	}
	return generalNamesOf(e)
}

// SubjectAltNames reads the subject alternative name extension.
func (x Extensions) SubjectAltNames() ([]GeneralName, error) {
	return x.generalNames(oidSubjectAltName, "subject alternative name")
}

// IssuerAltNames reads the issuer alternative name extension.
func (x Extensions) IssuerAltNames() ([]GeneralName, error) {
	return x.generalNames(oidIssuerAltName, "issuer alternative name")
}

// CertificateIssuer reads the certificate issuer extension of a revocation
// list entry (RFC 5280 5.3.3).
func (x Extensions) CertificateIssuer() ([]GeneralName, error) {
	return x.generalNames(oidCertificateIssuer, "certificate issuer")
}

// octets reads an extension that is an OCTET STRING.
func (x Extensions) octets(id asn1.ObjectIdentifier, what string) ([]byte, error) {
	e, ok, err := x.value(id, what)
	if !ok || err != nil {
		return nil, err
	}
	if !e.IsUniversal(der.TagOctetString) {
		return nil, malformed(what)
	}
	v, err := e.OctetString()
	if err != nil {
		return nil, derError(what, err)
	}
	// Present and empty differs from absent.
	if v == nil {
		v = []byte{}
	}
	return v, nil
}

// SubjectKeyID reads the subject key identifier extension (RFC 5280 4.2.1.2).
func (x Extensions) SubjectKeyID() ([]byte, error) {
	return x.octets(oidSubjectKeyID, "subject key identifier")
}

// Nonce reads the OCSP nonce extension (RFC 9654).
func (x Extensions) Nonce() ([]byte, error) { return x.octets(oidOCSPNonce, "nonce") }

// OCSPNoCheck reports whether the id-pkix-ocsp-nocheck extension is present
// (RFC 6960 4.2.2.2.1).
func (x Extensions) OCSPNoCheck() (bool, error) {
	const what = "OCSP no-check"
	e, ok, err := x.value(oidOCSPNoCheck, what)
	if !ok || err != nil {
		return false, err
	}
	if !e.IsUniversal(der.TagNull) || e.Null() != nil {
		return false, malformed(what)
	}
	return true, nil
}

// AuthorityKeyID is RFC 5280 4.2.1.1.
type AuthorityKeyID struct {
	// KeyID is nil when absent.
	KeyID []byte
	// Issuer and SerialNumber name the issuer's certificate. Both are present
	// or both are nil.
	Issuer       []GeneralName
	SerialNumber *big.Int
}

// AuthorityKeyID reads the authority key identifier extension.
func (x Extensions) AuthorityKeyID() (*AuthorityKeyID, error) {
	const what = "authority key identifier"
	e, ok, err := x.value(oidAuthorityKeyID, what)
	if !ok || err != nil {
		return nil, err
	}
	f, err := sequence(e, 0, 3, what)
	if err != nil {
		return nil, err
	}
	out := &AuthorityKeyID{}
	err = tagged(f, what, func(e der.Element) (err error) {
		switch e.Tag {
		case 0:
			if e.Constructed {
				return malformed(what)
			}
			out.KeyID = e.Content
		case 1:
			out.Issuer, err = generalNamesOf(e)
		case 2:
			if out.SerialNumber, err = e.BigInt(); err != nil {
				return derError(what, err)
			}
		default:
			return malformed(what)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if (out.Issuer == nil) != (out.SerialNumber == nil) {
		return nil, malformed(what)
	}
	return out, nil
}

// tagged calls f for optional context-tagged fields, which appear in the order
// of their tags and at most once.
func tagged(list []der.Element, what string, f func(der.Element) error) error {
	next := uint32(0)
	for _, e := range list {
		if e.Class != der.ClassContext || e.Tag < next {
			return malformed(what)
		}
		next = e.Tag + 1
		if err := f(e); err != nil {
			return err
		}
	}
	return nil
}

// GeneralSubtree is one subtree of name constraints.
type GeneralSubtree struct {
	Base GeneralName
	// Minimum is 0 and Maximum nil in every certificate that follows RFC 5280
	// 4.2.1.10; a validator must refuse other values.
	Minimum int
	Maximum *int
}

// NameConstraints is RFC 5280 4.2.1.10.
type NameConstraints struct {
	Permitted, Excluded []GeneralSubtree
}

// NameConstraints reads the name constraints extension.
func (x Extensions) NameConstraints() (*NameConstraints, error) {
	const what = "name constraints"
	e, ok, err := x.value(oidNameConstraints, what)
	if !ok || err != nil {
		return nil, err
	}
	f, err := sequence(e, 0, 2, what)
	if err != nil {
		return nil, err
	}
	out := &NameConstraints{}
	err = tagged(f, what, func(e der.Element) (err error) {
		switch e.Tag {
		case 0:
			out.Permitted, err = subtrees(e)
		case 1:
			out.Excluded, err = subtrees(e)
		default:
			return malformed(what)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func subtrees(e der.Element) ([]GeneralSubtree, error) {
	const what = "name constraints"
	list, err := fields(e, maxListEntries, what)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, malformed(what)
	}
	out := make([]GeneralSubtree, len(list))
	for i, item := range list {
		f, err := sequence(item, 1, 3, what)
		if err != nil {
			return nil, err
		}
		if out[i].Base, err = generalNameOf(f[0]); err != nil {
			return nil, err
		}
		err = tagged(f[1:], what, func(e der.Element) error {
			n, err := smallInt(e, what)
			switch {
			case err != nil:
				return err
			case e.Tag == 0:
				out[i].Minimum = n
			case e.Tag == 1:
				out[i].Maximum = &n
			default:
				return malformed(what)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// PolicyQualifier is one qualifier of a certificate policy.
type PolicyQualifier struct {
	ID asn1.ObjectIdentifier
	// Value is the complete encoding of the qualifier.
	Value []byte
}

// PolicyInformation is one certificate policy (RFC 5280 4.2.1.4).
type PolicyInformation struct {
	ID         asn1.ObjectIdentifier
	Qualifiers []PolicyQualifier
}

// Policies reads the certificate policies extension.
func (x Extensions) Policies() ([]PolicyInformation, error) {
	const what = "certificate policies"
	list, err := x.list(oidCertificatePolicies, what)
	if list == nil || err != nil {
		return nil, err
	}
	out := make([]PolicyInformation, len(list))
	for i, item := range list {
		f, err := sequence(item, 1, 2, what)
		if err != nil {
			return nil, err
		}
		if out[i].ID, err = oidOf(f[0]); err != nil {
			return nil, malformed(what)
		}
		if len(f) == 1 {
			continue
		}
		qualifiers, err := sequence(f[1], 1, maxListEntries, what)
		if err != nil {
			return nil, err
		}
		for _, q := range qualifiers {
			g, err := sequence(q, 2, 2, what)
			if err != nil {
				return nil, err
			}
			id, err := oidOf(g[0])
			if err != nil {
				return nil, malformed(what)
			}
			out[i].Qualifiers = append(out[i].Qualifiers, PolicyQualifier{ID: id, Value: g[1].Raw})
		}
	}
	return out, nil
}

// PolicyMapping is one pair of the policy mappings extension.
type PolicyMapping struct {
	IssuerDomain, SubjectDomain asn1.ObjectIdentifier
}

// PolicyMappings reads the policy mappings extension (RFC 5280 4.2.1.5).
func (x Extensions) PolicyMappings() ([]PolicyMapping, error) {
	const what = "policy mappings"
	list, err := x.list(oidPolicyMappings, what)
	if list == nil || err != nil {
		return nil, err
	}
	out := make([]PolicyMapping, len(list))
	for i, item := range list {
		f, err := sequence(item, 2, 2, what)
		if err != nil {
			return nil, err
		}
		if out[i].IssuerDomain, err = oidOf(f[0]); err != nil {
			return nil, malformed(what)
		}
		if out[i].SubjectDomain, err = oidOf(f[1]); err != nil {
			return nil, malformed(what)
		}
	}
	return out, nil
}

// PolicyConstraints is RFC 5280 4.2.1.11. A nil field is absent.
type PolicyConstraints struct {
	RequireExplicitPolicy, InhibitPolicyMapping *int
}

// PolicyConstraints reads the policy constraints extension.
func (x Extensions) PolicyConstraints() (*PolicyConstraints, error) {
	const what = "policy constraints"
	e, ok, err := x.value(oidPolicyConstraints, what)
	if !ok || err != nil {
		return nil, err
	}
	f, err := sequence(e, 1, 2, what)
	if err != nil {
		return nil, err
	}
	out := &PolicyConstraints{}
	err = tagged(f, what, func(e der.Element) error {
		n, err := smallInt(e, what)
		switch {
		case err != nil:
			return err
		case e.Tag == 0:
			out.RequireExplicitPolicy = &n
		case e.Tag == 1:
			out.InhibitPolicyMapping = &n
		default:
			return malformed(what)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// InhibitAnyPolicy reads the inhibit anyPolicy extension (RFC 5280 4.2.1.14).
func (x Extensions) InhibitAnyPolicy() (*int, error) {
	const what = "inhibit anyPolicy"
	e, ok, err := x.value(oidInhibitAnyPolicy, what)
	if !ok || err != nil {
		return nil, err
	}
	if !e.IsUniversal(der.TagInteger) {
		return nil, malformed(what)
	}
	n, err := smallInt(e, what)
	if err != nil {
		return nil, err
	}
	return &n, nil
}

// AccessDescription is one entry of an information access extension.
type AccessDescription struct {
	Method   asn1.ObjectIdentifier
	Location GeneralName
}

func (x Extensions) access(id asn1.ObjectIdentifier, what string) ([]AccessDescription, error) {
	list, err := x.list(id, what)
	if list == nil || err != nil {
		return nil, err
	}
	out := make([]AccessDescription, len(list))
	for i, item := range list {
		f, err := sequence(item, 2, 2, what)
		if err != nil {
			return nil, err
		}
		if out[i].Method, err = oidOf(f[0]); err != nil {
			return nil, malformed(what)
		}
		if out[i].Location, err = generalNameOf(f[1]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// AuthorityInfoAccess reads the authority information access extension
// (RFC 5280 4.2.2.1). The locations come from whoever wrote the certificate;
// guard any request made to them.
func (x Extensions) AuthorityInfoAccess() ([]AccessDescription, error) {
	return x.access(oidAuthorityInfoAccess, "authority information access")
}

// SubjectInfoAccess reads the subject information access extension.
func (x Extensions) SubjectInfoAccess() ([]AccessDescription, error) {
	return x.access(oidSubjectInfoAccess, "subject information access")
}

// ReasonFlags is the set of revocation reasons a distribution point or a
// revocation list covers (RFC 5280 4.2.1.13). Bit n stands for flag n.
type ReasonFlags uint16

// The reason flags.
const (
	FlagUnused ReasonFlags = 1 << iota
	FlagKeyCompromise
	FlagCACompromise
	FlagAffiliationChanged
	FlagSuperseded
	FlagCessationOfOperation
	FlagCertificateHold
	FlagPrivilegeWithdrawn
	FlagAACompromise
)

// DistributionPoint is one point of the CRL distribution points or freshest
// CRL extension.
type DistributionPoint struct {
	// FullName or RelativeName names the point; both may be nil when
	// CRLIssuer is set.
	FullName     []GeneralName
	RelativeName RDN
	// Reasons is meaningful only when HasReasons; without it the point covers
	// every reason.
	Reasons    ReasonFlags
	HasReasons bool
	CRLIssuer  []GeneralName
}

// CRLDistributionPoints reads the CRL distribution points extension.
func (x Extensions) CRLDistributionPoints() ([]DistributionPoint, error) {
	return x.distributionPoints(oidCRLDistributionPoints, "CRL distribution points")
}

// FreshestCRL reads the freshest CRL extension (RFC 5280 4.2.1.15).
func (x Extensions) FreshestCRL() ([]DistributionPoint, error) {
	return x.distributionPoints(oidFreshestCRL, "freshest CRL")
}

func (x Extensions) distributionPoints(id asn1.ObjectIdentifier, what string) ([]DistributionPoint, error) {
	list, err := x.list(id, what)
	if list == nil || err != nil {
		return nil, err
	}
	out := make([]DistributionPoint, len(list))
	for i, item := range list {
		f, err := sequence(item, 0, 3, what)
		if err != nil {
			return nil, err
		}
		p := &out[i]
		err = tagged(f, what, func(e der.Element) (err error) {
			switch e.Tag {
			case 0:
				p.FullName, p.RelativeName, err = distributionPointName(e)
			case 1:
				var bits uint32
				bits, err = namedBits(e, what)
				p.Reasons, p.HasReasons = ReasonFlags(bits&0x1ff), true
			case 2:
				p.CRLIssuer, err = generalNamesOf(e)
			default:
				return malformed(what)
			}
			return err
		})
		if err != nil {
			return nil, err
		}
		if p.FullName == nil && p.RelativeName == nil && p.CRLIssuer == nil {
			return nil, malformed(what)
		}
	}
	return out, nil
}

// distributionPointName reads the [0] wrapper of a DistributionPointName,
// which is explicit because it holds a CHOICE.
func distributionPointName(wrapper der.Element) (full []GeneralName, relative RDN, err error) {
	const what = "distribution point name"
	e, err := wrapper.Explicit()
	if err != nil {
		return nil, nil, derError(what, err)
	}
	switch {
	case e.IsContext(0):
		full, err = generalNamesOf(e)
	case e.IsContext(1):
		relative, err = rdnOf(e, maxNameElements)
	default:
		err = malformed(what)
	}
	return full, relative, err
}

// IssuingDistributionPoint is RFC 5280 5.2.5: the scope of a revocation list.
type IssuingDistributionPoint struct {
	FullName     []GeneralName
	RelativeName RDN
	// The list covers only end-entity, only CA, or only attribute
	// certificates.
	OnlyUserCerts, OnlyCACerts, OnlyAttributeCerts bool
	// Indirect lists name the certificate issuer per entry.
	Indirect bool
	// OnlySomeReasons is meaningful only when HasReasons.
	OnlySomeReasons ReasonFlags
	HasReasons      bool
}

// IssuingDistributionPoint reads the issuing distribution point extension of a
// revocation list.
func (x Extensions) IssuingDistributionPoint() (*IssuingDistributionPoint, error) {
	const what = "issuing distribution point"
	e, ok, err := x.value(oidIssuingDistributionPoint, what)
	if !ok || err != nil {
		return nil, err
	}
	f, err := sequence(e, 0, 6, what)
	if err != nil {
		return nil, err
	}
	p := &IssuingDistributionPoint{}
	flag := func(e der.Element, v *bool) (err error) {
		if *v, err = e.Bool(); err != nil {
			return malformed(what)
		}
		return nil
	}
	err = tagged(f, what, func(e der.Element) (err error) {
		switch e.Tag {
		case 0:
			p.FullName, p.RelativeName, err = distributionPointName(e)
		case 1:
			err = flag(e, &p.OnlyUserCerts)
		case 2:
			err = flag(e, &p.OnlyCACerts)
		case 3:
			var bits uint32
			bits, err = namedBits(e, what)
			p.OnlySomeReasons, p.HasReasons = ReasonFlags(bits&0x1ff), true
		case 4:
			err = flag(e, &p.Indirect)
		case 5:
			err = flag(e, &p.OnlyAttributeCerts)
		default:
			return malformed(what)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return p, nil
}

// QCStatement is one statement of the qualified certificate statements
// extension (RFC 3739 3.2.6).
type QCStatement struct {
	ID asn1.ObjectIdentifier
	// Info is the complete encoding of the statement's information, nil when
	// there is none.
	Info []byte
}

// QCStatements reads the qualified certificate statements extension.
func (x Extensions) QCStatements() ([]QCStatement, error) {
	const what = "QC statements"
	list, err := x.list(oidQCStatements, what)
	if list == nil || err != nil {
		return nil, err
	}
	out := make([]QCStatement, len(list))
	for i, item := range list {
		f, err := sequence(item, 1, 2, what)
		if err != nil {
			return nil, err
		}
		if out[i].ID, err = oidOf(f[0]); err != nil {
			return nil, malformed(what)
		}
		if len(f) == 2 {
			out[i].Info = f[1].Raw
		}
	}
	return out, nil
}

func (x Extensions) number(id asn1.ObjectIdentifier, what string) (*big.Int, error) {
	e, ok, err := x.value(id, what)
	if !ok || err != nil {
		return nil, err
	}
	// RFC 5280 5.2.3: non-negative, at most 20 octets.
	if !e.IsUniversal(der.TagInteger) || len(e.Content) > 21 {
		return nil, malformed(what)
	}
	n, err := e.BigInt()
	if err != nil || n.Sign() < 0 {
		return nil, malformed(what)
	}
	return n, nil
}

// CRLNumber reads the CRL number extension.
func (x Extensions) CRLNumber() (*big.Int, error) { return x.number(oidCRLNumber, "CRL number") }

// DeltaCRLIndicator reads the number of the base list a delta revocation list
// belongs to (RFC 5280 5.2.4).
func (x Extensions) DeltaCRLIndicator() (*big.Int, error) {
	return x.number(oidDeltaCRLIndicator, "delta CRL indicator")
}

// RevocationReason is a CRLReason (RFC 5280 5.3.1).
type RevocationReason int

// The revocation reasons. The value 7 is not used.
const (
	ReasonUnspecified          RevocationReason = 0
	ReasonKeyCompromise        RevocationReason = 1
	ReasonCACompromise         RevocationReason = 2
	ReasonAffiliationChanged   RevocationReason = 3
	ReasonSuperseded           RevocationReason = 4
	ReasonCessationOfOperation RevocationReason = 5
	ReasonCertificateHold      RevocationReason = 6
	ReasonRemoveFromCRL        RevocationReason = 8
	ReasonPrivilegeWithdrawn   RevocationReason = 9
	ReasonAACompromise         RevocationReason = 10
)

var reasonNames = [...]string{"unspecified", "keyCompromise", "cACompromise", "affiliationChanged", "superseded",
	"cessationOfOperation", "certificateHold", "", "removeFromCRL", "privilegeWithdrawn", "aACompromise"}

// String returns the name of RFC 5280, or the number of an unassigned value.
func (r RevocationReason) String() string {
	if r >= 0 && int(r) < len(reasonNames) && reasonNames[r] != "" {
		return reasonNames[r]
	}
	return strconv.Itoa(int(r))
}

func reasonOf(e der.Element) (RevocationReason, error) {
	const what = "reason code"
	if !e.IsUniversal(der.TagEnumerated) {
		return 0, malformed(what)
	}
	n, err := e.Int64()
	if err != nil || n < 0 || n >= int64(len(reasonNames)) || reasonNames[n] == "" {
		return 0, malformed(what)
	}
	return RevocationReason(n), nil
}

// ReasonCode reads the reason code of a revocation list entry. present is false
// when there is none.
func (x Extensions) ReasonCode() (reason RevocationReason, present bool, err error) {
	e, ok, err := x.value(oidReasonCode, "reason code")
	if !ok || err != nil {
		return 0, ok, err
	}
	reason, err = reasonOf(e)
	return reason, true, err
}

// InvalidityDate reads the invalidity date of a revocation list entry. It
// returns the zero time when there is none.
func (x Extensions) InvalidityDate() (time.Time, error) {
	const what = "invalidity date"
	e, ok, err := x.value(oidInvalidityDate, what)
	if !ok || err != nil {
		return time.Time{}, err
	}
	return generalizedTime(e, what)
}

func generalizedTime(e der.Element, what string) (time.Time, error) {
	if !e.IsUniversal(der.TagGeneralizedTime) {
		return time.Time{}, malformed(what)
	}
	t, err := e.Time()
	if err != nil {
		return time.Time{}, malformed(what)
	}
	return t, nil
}
