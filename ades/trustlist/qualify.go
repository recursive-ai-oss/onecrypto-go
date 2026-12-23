package trustlist

// Qualification of a certificate (ETSI TS 119 615 sections 4.3 and 4.4).

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

// Status says whether a certificate is qualified for one use. The zero value
// is Indeterminate.
type Status uint8

// The statuses.
const (
	Indeterminate Status = iota
	NotQualified
	Qualified
)

// String returns "indeterminate", "not-qualified" or "qualified".
func (s Status) String() string {
	switch s {
	case NotQualified:
		return "not-qualified"
	case Qualified:
		return "qualified"
	}
	return "indeterminate"
}

// Type is what a certificate is for. The zero value is TypeESignature.
type Type uint8

// The types: a signature of a natural person, the seal of a legal person, and
// the authentication of a web site.
const (
	TypeESignature Type = iota
	TypeESeal
	TypeWebAuthentication
)

// Qualification is what the lists say about a certificate. The zero value
// says nothing: every status is Indeterminate.
type Qualification struct {
	ESignature, ESeal, Web Status
	// Type is what the certificate, or the list for it, says it is for.
	Type Type
	// QSCD is true when the private key is on a qualified signature or seal
	// creation device. It is only set for a qualified certificate.
	QSCD bool
	// ServiceStatus is the status URI, at the time asked about, of the service
	// that issued the certificate. Empty when none was found.
	ServiceStatus string
	// Notes says how the answer was reached.
	Notes []string
}

// Qualified reports whether the certificate is qualified for any use.
func (q Qualification) Qualified() bool {
	return q.ESignature == Qualified || q.ESeal == Qualified || q.Web == Qualified
}

// eidas is the day Regulation (EU) 910/2014 took effect.
var eidas = time.Date(2016, 7, 1, 0, 0, 0, 0, time.UTC)

const (
	infoBase   = listBase + "SvcInfoExt/"
	maxMatches = 64
)

// Qualify says whether cert is qualified at the instant at, which for a
// signature is the earliest time it is proven to have existed. intermediates
// may complete the path from cert to a listed service.
//
// The certificate must chain, by its signatures, to a certificate of a CA/QC
// service that was granted both when the certificate was issued and at at, for
// the certificate's use. What the certificate says of itself (its
// qcStatements) is then amended by the service's qualifiers. Qualify does not
// check revocation or validity: a signature is validated apart.
//
// When a limit stops the search for a path, what was not found is
// Indeterminate, never NotQualified: certificates from anywhere can be among
// the intermediates and take up the search.
func (s *Set) Qualify(cert *pkix.Certificate, at time.Time, intermediates []*pkix.Certificate) Qualification {
	not := func(note string) Qualification {
		return Qualification{ESignature: NotQualified, ESeal: NotQualified, Web: NotQualified, Notes: []string{note}}
	}
	if cert == nil {
		return Qualification{Notes: []string{"no certificate"}}
	}
	if s == nil || !s.ListOfLists.Used {
		return not("no trusted list is in use")
	}

	var anchors []validate.Anchor
	s.usable(func(service *Service) {
		if !isCA(service.Type) {
			return
		}
		for _, c := range service.parsed {
			if !slices.ContainsFunc(anchors, func(a validate.Anchor) bool { return bytes.Equal(a.Certificate.Raw, c.Raw) }) {
				anchors = append(anchors, validate.Anchor{Certificate: c})
			}
		}
	})
	// The signatures of the path are judged when the certificate was issued.
	report, _ := validate.Validate(cert, &validate.Options{
		Anchors: anchors, Intermediates: intermediates, Time: cert.NotBefore.Add(time.Second),
		LenientStructure: true, IgnoreAnchorValidity: true, Revocation: validate.RequireNone,
	})
	// An answer that could be lower only because the search was cut short.
	cutShort := Qualification{Notes: []string{"a limit stopped the search for a certification service"}}
	if report.ChainVerdict != validate.Valid || len(report.Chain) < 2 {
		if report.LimitReached {
			return cutShort
		}
		return not("the certificate does not chain to a listed certification service")
	}
	issuer := report.Chain[len(report.Chain)-1].Certificate

	statements, err := readStatements(cert)
	if err != nil {
		return Qualification{Notes: []string{"the qcStatements of the certificate cannot be read"}}
	}

	var found []Qualification
	more := false
	out := not("no certification service for this certificate was trusted at the time")
	s.usable(func(service *Service) {
		if !slices.ContainsFunc(service.parsed, func(c *pkix.Certificate) bool {
			return c.Subject.Match(issuer.Subject) && bytes.Equal(c.PublicKey.Raw, issuer.PublicKey.Raw)
		}) {
			return
		}
		now, ok := service.At(at)
		if !ok {
			return
		}
		if now.Type == ServiceCAQC && out.ServiceStatus == "" {
			out.ServiceStatus = now.Status
		}
		then, ok := service.At(cert.NotBefore)
		if !ok || now.Type != ServiceCAQC || then.Type != ServiceCAQC || !grantedAt(now, at) || !grantedAt(then, cert.NotBefore) {
			return
		}
		if len(found) >= maxMatches {
			more = true
			return
		}
		q := judge(cert, statements, now)
		q.ServiceStatus = now.Status
		found = append(found, q)
	})
	if more {
		// A service that was not looked at may disagree with the others.
		return Qualification{ServiceStatus: out.ServiceStatus, Notes: []string{"too many services are listed for the issuer"}}
	}
	if len(found) == 0 {
		// Another path might have led to a service that was granted.
		if report.LimitReached {
			return cutShort
		}
		return out
	}
	// Services that disagree leave the question open.
	q := found[0]
	for _, other := range found[1:] {
		agree := func(a *Status, b Status) {
			if *a != b {
				*a = Indeterminate
				q.Notes = append(q.Notes, "the services listed for the issuer disagree")
			}
		}
		agree(&q.ESignature, other.ESignature)
		agree(&q.ESeal, other.ESeal)
		agree(&q.Web, other.Web)
		q.QSCD = q.QSCD && other.QSCD
	}
	return q
}

// grantedAt reports whether the state is one under which certificates issued
// or used at t may be qualified.
func grantedAt(i *Instance, t time.Time) bool {
	if t.Before(eidas) {
		return active(i.Status)
	}
	return i.Status == StatusGranted
}

// statements is what a certificate says of itself (ETSI EN 319 412-5).
type statements struct {
	compliance, qscd bool
	types            []Type
}

var (
	oidQCStatements = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}
	oidQcCompliance = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 1}
	oidQcSSCD       = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 4}
	oidQcType       = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6}
)

func readStatements(c *pkix.Certificate) (statements, error) {
	var out statements
	x, ok := c.Extension(oidQCStatements)
	if !ok {
		return out, nil
	}
	bad := formatError("malformed qcStatements")
	e, rest, err := der.Parse(x.Value)
	if err != nil || len(rest) != 0 || !e.IsUniversal(der.TagSequence) {
		return out, bad
	}
	list, err := e.Children()
	if err != nil || len(list) > 64 {
		return out, bad
	}
	for _, statement := range list {
		f, err := statement.Children()
		if err != nil || len(f) == 0 {
			return out, bad
		}
		id, err := f[0].OID()
		if err != nil {
			return out, bad
		}
		switch {
		case id.Equal(oidQcCompliance):
			out.compliance = true
		case id.Equal(oidQcSSCD):
			out.qscd = true
		case id.Equal(oidQcType) && len(f) == 2:
			types, err := f[1].Children()
			if err != nil || len(types) > 8 {
				return out, bad
			}
			for _, t := range types {
				oid, err := t.OID()
				if err != nil {
					return out, bad
				}
				// id-etsi-qct-esign, -eseal and -web.
				for i, kind := range []Type{TypeESignature, TypeESeal, TypeWebAuthentication} {
					if oid.Equal(append(slices.Clip(oidQcType), i+1)) {
						out.types = append(out.types, kind)
					}
				}
			}
		}
	}
	return out, nil
}

// judge applies the service's qualifiers and purposes to what the certificate
// says.
func judge(cert *pkix.Certificate, s statements, service *Instance) Qualification {
	q := Qualification{ESignature: NotQualified, ESeal: NotQualified, Web: NotQualified}
	open := func(note string) Qualification {
		q.ESignature, q.ESeal, q.Web, q.QSCD = Indeterminate, Indeterminate, Indeterminate, false
		q.Notes = append(q.Notes, note)
		return q
	}
	if service.Unprocessed {
		return open("the service has a critical extension that is not processed")
	}
	qualifiers := map[string]bool{}
	for _, element := range service.Qualifications {
		if len(element.Qualifiers) == 0 {
			continue
		}
		switch element.Criteria.match(cert) {
		case unknown:
			return open("a criterion of the service's qualifications cannot be evaluated")
		case yes:
			for _, u := range element.Qualifiers {
				qualifiers[strings.TrimPrefix(u, infoBase)] = true
			}
		}
	}

	var forced []Type
	for _, f := range []struct {
		qualifier string
		kind      Type
	}{{"QCForESig", TypeESignature}, {"QCForESeal", TypeESeal}, {"QCForWSA", TypeWebAuthentication}} {
		if qualifiers[f.qualifier] {
			forced = append(forced, f.kind)
		}
	}
	types := s.types
	if forced != nil {
		types = forced
	}
	if len(types) == 0 {
		types = []Type{TypeESignature}
	}
	if len(types) != 1 {
		return open("the certificate is for more than one use")
	}
	q.Type = types[0]

	compliant := (s.compliance || qualifiers["QCStatement"]) && !qualifiers["NotQualified"]
	if !compliant {
		return q
	}
	// The service must be listed for the use. Lists from before July 2016 name
	// none, and their services were for signatures.
	purposes := []string{ForSignatures, ForSeals, ForWebAuthentication}
	listed := slices.ContainsFunc(purposes, func(p string) bool { return slices.Contains(service.AdditionalInformation, p) })
	switch {
	case slices.Contains(service.AdditionalInformation, purposes[q.Type]):
	case !listed && q.Type == TypeESignature && cert.NotBefore.Before(eidas):
	case !listed:
		return open("the service does not say what its certificates are for")
	default:
		q.Notes = append(q.Notes, "the service is not listed for the certificate's use")
		return q
	}
	switch q.Type {
	case TypeESignature:
		q.ESignature = Qualified
	case TypeESeal:
		q.ESeal = Qualified
	case TypeWebAuthentication:
		q.Web = Qualified
		return q
	}

	with := qualifiers["QCWithSSCD"] || qualifiers["QCWithQSCD"] || qualifiers["QCQSCDManagedOnBehalf"]
	without := qualifiers["QCNoSSCD"] || qualifiers["QCNoQSCD"]
	switch {
	case with && without:
		q.Notes = append(q.Notes, "the service's qualifiers disagree about the device")
	case without:
	case with:
		q.QSCD = true
	default:
		q.QSCD = s.qscd
	}
	return q
}

type truth uint8

const (
	no truth = iota
	yes
	unknown
)

func of(b bool) truth {
	if b {
		return yes
	}
	return no
}

var keyUsageNames = []string{
	"digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement",
	"keyCertSign", "crlSign", "encipherOnly", "decipherOnly",
}

// match evaluates criteria on a certificate. An empty list is not understood.
func (c *Criteria) match(cert *pkix.Certificate) truth {
	if c.Unknown {
		return unknown
	}
	var results []truth
	usage, present, err := cert.KeyUsage()
	for _, set := range c.KeyUsage {
		r := of(present && err == nil && len(set) > 0)
		for name, want := range set {
			bit := slices.Index(keyUsageNames, name)
			if bit < 0 {
				r = unknown
				break
			}
			if (usage&x509.KeyUsage(1<<bit) != 0) != want {
				r = no
			}
		}
		results = append(results, r)
	}
	all := func(have []string, want []string) truth {
		return of(len(want) > 0 && !slices.ContainsFunc(want, func(w string) bool { return !slices.Contains(have, w) }))
	}
	if len(c.Policies) > 0 {
		policies, err := cert.Extensions.Policies()
		var have []string
		for _, p := range policies {
			have = append(have, p.ID.String())
		}
		for _, set := range c.Policies {
			r := all(have, set)
			if err != nil {
				r = unknown
			}
			results = append(results, r)
		}
	}
	if len(c.SubjectAttributes) > 0 {
		var have []string
		for _, rdn := range cert.Subject.RDNs {
			for _, a := range rdn {
				have = append(have, a.Type.String())
			}
		}
		for _, set := range c.SubjectAttributes {
			results = append(results, all(have, set))
		}
	}
	if len(c.Purposes) > 0 {
		purposes, err := cert.Extensions.ExtendedKeyUsage()
		var have []string
		for _, p := range purposes {
			have = append(have, p.String())
		}
		for _, set := range c.Purposes {
			r := all(have, set)
			if err != nil {
				r = unknown
			}
			results = append(results, r)
		}
	}
	for i := range c.Lists {
		results = append(results, c.Lists[i].match(cert))
	}
	if len(results) == 0 {
		return unknown
	}
	switch c.Assert {
	case "all":
		if slices.Contains(results, no) {
			return no
		}
		if slices.Contains(results, unknown) {
			return unknown
		}
		return yes
	case "atLeastOne":
		if slices.Contains(results, yes) {
			return yes
		}
		if slices.Contains(results, unknown) {
			return unknown
		}
		return no
	case "none":
		if slices.Contains(results, yes) {
			return no
		}
		if slices.Contains(results, unknown) {
			return unknown
		}
		return yes
	}
	return unknown
}
