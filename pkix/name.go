package pkix

import (
	"encoding/asn1"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
)

// Attribute types of distinguished names.
var (
	OIDCommonName         = asn1.ObjectIdentifier{2, 5, 4, 3}
	OIDSerialNumber       = asn1.ObjectIdentifier{2, 5, 4, 5}
	OIDCountry            = asn1.ObjectIdentifier{2, 5, 4, 6}
	OIDLocality           = asn1.ObjectIdentifier{2, 5, 4, 7}
	OIDProvince           = asn1.ObjectIdentifier{2, 5, 4, 8}
	OIDStreetAddress      = asn1.ObjectIdentifier{2, 5, 4, 9}
	OIDOrganization       = asn1.ObjectIdentifier{2, 5, 4, 10}
	OIDOrganizationalUnit = asn1.ObjectIdentifier{2, 5, 4, 11}
	OIDUserID             = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}
	OIDDomainComponent    = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	OIDEmailAddress       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
)

// NewAttribute returns an attribute with a string value: a PrintableString for
// a country or serial number, an IA5String for an e-mail address or domain
// component, and a UTF8String otherwise (RFC 5280 4.1.2.4).
func NewAttribute(id asn1.ObjectIdentifier, value string) (AttributeTypeAndValue, error) {
	var b der.Builder
	switch {
	case id.Equal(OIDCountry), id.Equal(OIDSerialNumber):
		b.PrintableString(value)
	case id.Equal(OIDEmailAddress), id.Equal(OIDDomainComponent):
		b.IA5String(value)
	default:
		b.UTF8String(value)
	}
	v, err := b.Bytes()
	if err != nil {
		return AttributeTypeAndValue{}, errs.Wrap(errs.ErrFormat, "pkix: attribute value", err)
	}
	return AttributeTypeAndValue{Type: id, Value: v}, nil
}

// NewName encodes a name from its relative names, in the order of the
// encoding: the most significant, such as the country, first.
func NewName(rdns ...RDN) (Name, error) {
	var b der.Builder
	var bad error
	b.Sequence(func(b *der.Builder) {
		for _, r := range rdns {
			if len(r) == 0 {
				bad = malformed("name: empty relative name")
			}
			b.Set(func(b *der.Builder) {
				for _, a := range r {
					if _, err := parseOptions.Decode(a.Value); err != nil {
						bad = malformed("name: attribute value")
					}
					b.Sequence(func(b *der.Builder) {
						b.OID(a.Type)
						b.Raw(derElement(a.Value))
					})
				}
			})
		}
	})
	raw, err := b.Bytes()
	if bad != nil {
		err = bad
	}
	if err != nil {
		return Name{}, errs.Wrap(errs.ErrFormat, "pkix: name cannot be encoded", err)
	}
	return ParseName(raw)
}

// The keywords read in name strings: those of RFC 4514 3 and a few in common
// use.
var keywords = map[string]asn1.ObjectIdentifier{
	"CN": OIDCommonName, "L": OIDLocality, "ST": OIDProvince, "S": OIDProvince, "O": OIDOrganization,
	"OU": OIDOrganizationalUnit, "C": OIDCountry, "STREET": OIDStreetAddress, "DC": OIDDomainComponent,
	"UID": OIDUserID, "E": OIDEmailAddress, "EMAILADDRESS": OIDEmailAddress, "SERIALNUMBER": OIDSerialNumber,
}

// ParseNameString reads a name written as RFC 4514 has it, most specific
// relative name first: "CN=Example,O=Org,C=CH". White space around separators
// that is not escaped is ignored. The empty string is the empty name.
func ParseNameString(s string) (Name, error) {
	if len(s) > 64<<10 {
		return Name{}, errs.New(errs.ErrLimit, "pkix: name too long")
	}
	var rdns []RDN
	var current RDN
	count := 0
	for len(s) > 0 {
		if count++; count > maxNameElements {
			return Name{}, tooMany("attributes in a name")
		}
		keyword, rest, found := strings.Cut(s, "=")
		if !found {
			return Name{}, malformed("name string: no '='")
		}
		id, err := attributeType(strings.Trim(keyword, " "))
		if err != nil {
			return Name{}, err
		}
		value, separator, rest, err := attributeValue(strings.TrimLeft(rest, " "))
		if err != nil {
			return Name{}, err
		}
		a := AttributeTypeAndValue{Type: id}
		if value.encoded != nil {
			a.Value = value.encoded
		} else if a, err = NewAttribute(id, value.text); err != nil {
			return Name{}, err
		}
		current = append(current, a)
		if separator != '+' {
			rdns, current = append(rdns, current), nil
		}
		if separator != 0 && len(rest) == 0 {
			return Name{}, malformed("name string: nothing after a separator")
		}
		s = rest
	}
	slices.Reverse(rdns)
	return NewName(rdns...)
}

func attributeType(s string) (asn1.ObjectIdentifier, error) {
	if id, ok := keywords[strings.ToUpper(s)]; ok {
		return id, nil
	}
	bad := malformed("name string: attribute type")
	var id asn1.ObjectIdentifier
	for _, part := range strings.Split(s, ".") {
		n, err := strconv.ParseUint(part, 10, 31)
		if err != nil || len(part) > 1 && part[0] == '0' || len(id) >= 64 {
			return nil, bad
		}
		id = append(id, int(n))
	}
	if len(id) < 2 || id[0] > 2 || id[0] < 2 && id[1] > 39 {
		return nil, bad
	}
	return id, nil
}

type nameValue struct {
	text    string
	encoded []byte
}

// attributeValue reads one value up to an unescaped separator, which is 0 at
// the end of the string.
func attributeValue(s string) (v nameValue, separator byte, rest string, err error) {
	bad := malformed("name string: value")
	if strings.HasPrefix(s, "#") {
		end := strings.IndexAny(s, ",+")
		if end < 0 {
			end = len(s)
		} else {
			separator, rest = s[end], s[end+1:]
		}
		v.encoded, err = hex.DecodeString(strings.TrimRight(s[1:end], " "))
		if err == nil {
			_, err = parseOptions.Decode(v.encoded)
		}
		if err != nil {
			err = bad
		}
		return v, separator, rest, err
	}
	var out []byte
	// kept is the length up to the last octet that is not a bare space.
	kept := 0
	i := 0
	for ; i < len(s); i++ {
		c := s[i]
		if c == ',' || c == '+' {
			separator, rest = c, s[i+1:]
			break
		}
		switch c {
		case '"', ';', '<', '>', 0:
			return v, 0, "", bad
		case '\\':
			if i+1 >= len(s) {
				return v, 0, "", bad
			}
			if strings.IndexByte(`"+,;<>\ #=`, s[i+1]) >= 0 {
				out = append(out, s[i+1])
				i++
			} else if i+2 < len(s) {
				b, err := hex.DecodeString(s[i+1 : i+3])
				if err != nil {
					return v, 0, "", bad
				}
				out = append(out, b[0])
				i += 2
			} else {
				return v, 0, "", bad
			}
			kept = len(out)
		default:
			out = append(out, c)
			if c != ' ' {
				kept = len(out)
			}
		}
	}
	out = out[:kept]
	if !utf8.Valid(out) {
		return v, 0, "", bad
	}
	v.text = string(out)
	return v, separator, rest, nil
}

// Encode returns the encoding of a general name from the fields of its Kind.
// X400Address and EDIPartyName are copied from Raw.
func (g GeneralName) Encode() ([]byte, error) {
	var b der.Builder
	tag := uint32(g.Kind)
	switch g.Kind {
	case OtherName:
		v, err := parseOptions.Decode(g.Value)
		if err != nil {
			return nil, derError("other name value", err)
		}
		b.Constructed(der.ClassContext, tag, func(b *der.Builder) {
			b.OID(g.OID)
			b.Explicit(0, func(b *der.Builder) { b.Raw(v.Raw) })
		})
	case RFC822Name, DNSName, URIName:
		for i := range len(g.Text) {
			if g.Text[i] >= utf8.RuneSelf {
				return nil, malformed("general name: not ASCII")
			}
		}
		b.Primitive(der.ClassContext, tag, []byte(g.Text))
	case DirectoryName:
		raw := g.Directory.Raw
		if raw == nil {
			n, err := NewName(g.Directory.RDNs...)
			if err != nil {
				return nil, err
			}
			raw = n.Raw
		}
		b.Explicit(tag, func(b *der.Builder) { b.Raw(raw) })
	case IPAddress:
		if n := len(g.IP); n != 4 && n != 8 && n != 16 && n != 32 {
			return nil, malformed("general name: IP address length")
		}
		b.Primitive(der.ClassContext, tag, g.IP)
	case RegisteredID:
		var inner der.Builder
		inner.OID(g.OID)
		raw, err := inner.Bytes()
		if err != nil {
			return nil, errs.Wrap(errs.ErrFormat, "pkix: registered ID", err)
		}
		e, err := decode(raw, "registered ID")
		if err != nil {
			return nil, err
		}
		b.Primitive(der.ClassContext, tag, e.Content)
	case X400Address, EDIPartyName:
		e, err := decode(g.Raw, "general name")
		if err != nil || !e.IsContext(tag) {
			return nil, malformed("general name")
		}
		b.Raw(g.Raw)
	default:
		return nil, malformed("general name: unknown form")
	}
	raw, err := b.Bytes()
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkix: general name", err)
	}
	return raw, nil
}

// Text returns the value of an attribute that is a character string.
func (a AttributeTypeAndValue) Text() (string, error) {
	e, err := decode(a.Value, "attribute value")
	if err != nil {
		return "", err
	}
	s, err := e.Text()
	if err != nil {
		return "", derError("attribute value", err)
	}
	return s, nil
}
