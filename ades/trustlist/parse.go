package trustlist

import (
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

const (
	nsTSL = "http://uri.etsi.org/02231/v2#"
	nsXML = "http://www.w3.org/XML/1998/namespace"
)

// Parse reads a trusted list. It does not check its signature: what it returns
// is only what the bytes say. [Load] checks signatures. limits may be nil.
//
// The error matches onecrypto.ErrFormat or onecrypto.ErrLimit.
func Parse(data []byte, limits *Limits) (*List, error) {
	var l Limits
	if limits != nil {
		l = *limits
	}
	l = l.withDefaults()
	d, err := xmldsig.Parse(data, xmldsig.Limits{MaxSize: l.MaxSize})
	if err != nil {
		return nil, err
	}
	return read(d.Root(), l)
}

func child(e xmldsig.Element, path ...string) xmldsig.Element {
	for _, p := range path {
		e, _ = e.Child(nsTSL, p)
	}
	return e
}

func children(e xmldsig.Element, name string) []xmldsig.Element {
	var out []xmldsig.Element
	for _, c := range e.Children() {
		if n := c.Name(); n.Space == nsTSL && n.Local == name {
			out = append(out, c)
		}
	}
	return out
}

// localChildren returns the children of a name in any namespace: qualifications
// and criteria come from schemas of their own.
func localChildren(e xmldsig.Element, name string) []xmldsig.Element {
	var out []xmldsig.Element
	for _, c := range e.Children() {
		if c.Name().Local == name {
			out = append(out, c)
		}
	}
	return out
}

func text(e xmldsig.Element, path ...string) string { return trimmed(child(e, path...).Text()) }

// name is the English one of a multilingual name, else the first.
func name(e xmldsig.Element) string {
	first := ""
	for i, n := range children(e, "Name") {
		if lang, _ := n.Attr(nsXML, "lang"); strings.EqualFold(lang, "en") {
			return trimmed(n.Text())
		}
		if i == 0 {
			first = trimmed(n.Text())
		}
	}
	return first
}

func number(e xmldsig.Element, field string) (int, error) {
	n, err := strconv.Atoi(text(e, field))
	if err != nil || n < 0 {
		return 0, formatError("malformed " + field)
	}
	return n, nil
}

// date reads a dateTime, zero when there is none.
func date(e xmldsig.Element) (time.Time, error) {
	s := trimmed(e.Text())
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, formatError("malformed date")
	}
	return t.UTC(), nil
}

// certificates returns the X509Certificate elements of the digital identities
// under e.
func certificates(e xmldsig.Element, l Limits, have [][]byte) ([][]byte, error) {
	for _, id := range children(e, "DigitalId") {
		for _, x := range children(id, "X509Certificate") {
			if len(have) >= l.MaxCertificates {
				return nil, limited("certificate count")
			}
			der, err := base64.StdEncoding.DecodeString(strings.Map(func(r rune) rune {
				if strings.ContainsRune(" \t\r\n", r) {
					return -1
				}
				return r
			}, x.Text()))
			if err != nil {
				return nil, formatError("malformed base64")
			}
			have = append(have, der)
		}
	}
	return have, nil
}

func read(root xmldsig.Element, l Limits) (*List, error) {
	if n := root.Name(); n.Space != nsTSL || n.Local != "TrustServiceStatusList" {
		return nil, formatError("not a trusted list")
	}
	info := child(root, "SchemeInformation")
	if info.IsZero() {
		return nil, formatError("no scheme information")
	}
	list := &List{Type: text(info, "TSLType"), Territory: text(info, "SchemeTerritory"), Operator: name(child(info, "SchemeOperatorName"))}
	var err error
	if list.Version, err = number(info, "TSLVersionIdentifier"); err != nil {
		return nil, err
	}
	if list.Sequence, err = number(info, "TSLSequenceNumber"); err != nil {
		return nil, err
	}
	if list.Issued, err = date(child(info, "ListIssueDateTime")); err != nil {
		return nil, err
	}
	if list.NextUpdate, err = date(child(info, "NextUpdate", "dateTime")); err != nil {
		return nil, err
	}
	pointers := children(child(info, "PointersToOtherTSL"), "OtherTSLPointer")
	if len(pointers) > l.MaxPointers {
		return nil, limited("pointer count")
	}
	for _, p := range pointers {
		out := Pointer{Location: text(p, "TSLLocation")}
		for _, identity := range children(child(p, "ServiceDigitalIdentities"), "ServiceDigitalIdentity") {
			if out.Certificates, err = certificates(identity, l, out.Certificates); err != nil {
				return nil, err
			}
		}
		for _, other := range children(child(p, "AdditionalInformation"), "OtherInformation") {
			for _, x := range other.Children() {
				switch x.Name().Local {
				case "SchemeTerritory":
					out.Territory = trimmed(x.Text())
				case "TSLType":
					out.Type = trimmed(x.Text())
				case "MimeType":
					out.MIMEType = trimmed(x.Text())
				}
			}
		}
		list.Pointers = append(list.Pointers, out)
	}
	services := 0
	for _, p := range children(child(root, "TrustServiceProviderList"), "TrustServiceProvider") {
		provider := Provider{Name: name(child(p, "TSPInformation", "TSPName"))}
		for _, s := range children(child(p, "TSPServices"), "TSPService") {
			if services++; services > l.MaxServices {
				return nil, limited("service count")
			}
			current, err := instance(child(s, "ServiceInformation"), l)
			if err != nil {
				return nil, err
			}
			service := Service{Instance: current}
			history := children(child(s, "ServiceHistory"), "ServiceHistoryInstance")
			if len(history) > l.MaxHistory {
				return nil, limited("service history")
			}
			for _, h := range history {
				past, err := instance(h, l)
				if err != nil {
					return nil, err
				}
				service.History = append(service.History, past)
			}
			provider.Services = append(provider.Services, service)
		}
		list.Providers = append(list.Providers, provider)
	}
	return list, nil
}

func instance(e xmldsig.Element, l Limits) (Instance, error) {
	i := Instance{
		Type: text(e, "ServiceTypeIdentifier"), Name: name(child(e, "ServiceName")), Status: text(e, "ServiceStatus"),
	}
	var err error
	if i.Since, err = date(child(e, "StatusStartingTime")); err != nil {
		return i, err
	}
	if i.Type == "" || i.Status == "" || i.Since.IsZero() {
		return i, formatError("a service without type, status or starting time")
	}
	if i.Certificates, err = certificates(child(e, "ServiceDigitalIdentity"), l, nil); err != nil {
		return i, err
	}
	// One that cannot be read identifies nothing and anchors nothing.
	for _, der := range i.Certificates {
		if c, err := pkix.ParseCertificate(der, nil); err == nil {
			i.parsed = append(i.parsed, c)
		}
	}
	for _, x := range children(child(e, "ServiceInformationExtensions"), "Extension") {
		critical, _ := x.Attr("", "Critical")
		for _, c := range x.Children() {
			switch c.Name().Local {
			case "AdditionalServiceInformation":
				for _, u := range localChildren(c, "URI") {
					i.AdditionalInformation = append(i.AdditionalInformation, trimmed(u.Text()))
				}
			case "Qualifications":
				for _, q := range localChildren(c, "QualificationElement") {
					element := QualificationElement{}
					for _, set := range localChildren(q, "Qualifiers") {
						for _, one := range localChildren(set, "Qualifier") {
							uri, _ := one.Attr("", "uri")
							element.Qualifiers = append(element.Qualifiers, uri)
						}
					}
					lists := localChildren(q, "CriteriaList")
					if len(lists) != 1 {
						element.Criteria = Criteria{Unknown: true}
					} else if element.Criteria, err = criteria(lists[0], l, 1); err != nil {
						return i, err
					}
					i.Qualifications = append(i.Qualifications, element)
				}
			case "TakenOverBy", "expiredCertsRevocationInfo":
			default:
				if critical == "true" || critical == "1" {
					i.Unprocessed = true
				}
			}
		}
	}
	return i, nil
}

// identifiers returns the text of the Identifier, or of the element itself,
// of each child of a name.
func identifiers(e xmldsig.Element, name string) []string {
	var out []string
	for _, c := range localChildren(e, name) {
		if id := localChildren(c, "Identifier"); len(id) == 1 {
			c = id[0]
		}
		out = append(out, strings.TrimPrefix(trimmed(c.Text()), "urn:oid:"))
	}
	return out
}

// criteria reads a CriteriaList. Its depth is bounded, so the recursion is.
func criteria(e xmldsig.Element, l Limits, depth int) (Criteria, error) {
	if depth > l.MaxCriteriaDepth {
		return Criteria{}, limited("criteria depth")
	}
	c := Criteria{}
	c.Assert, _ = e.Attr("", "assert")
	for _, x := range e.Children() {
		switch x.Name().Local {
		case "KeyUsage":
			bits := map[string]bool{}
			for _, b := range localChildren(x, "KeyUsageBit") {
				n, _ := b.Attr("", "name")
				value := trimmed(b.Text())
				bits[n] = value == "true" || value == "1"
			}
			c.KeyUsage = append(c.KeyUsage, bits)
		case "PolicySet":
			c.Policies = append(c.Policies, identifiers(x, "PolicyIdentifier"))
		case "CriteriaList":
			nested, err := criteria(x, l, depth+1)
			if err != nil {
				return c, err
			}
			c.Lists = append(c.Lists, nested)
		case "otherCriteriaList":
			for _, o := range x.Children() {
				switch o.Name().Local {
				case "CertSubjectDNAttribute":
					c.SubjectAttributes = append(c.SubjectAttributes, identifiers(o, "AttributeOID"))
				case "ExtendedKeyUsage":
					c.Purposes = append(c.Purposes, identifiers(o, "KeyPurposeId"))
				default:
					c.Unknown = true
				}
			}
		case "Description":
		default:
			c.Unknown = true
		}
	}
	return c, nil
}
