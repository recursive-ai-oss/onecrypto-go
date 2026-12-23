package pkix

import (
	"bytes"
	"encoding/asn1"
	"slices"
	"strings"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto/der"
)

// GeneralNameKind is the choice of a GeneralName (RFC 5280 4.2.1.6). The values
// are the context tags of the encoding.
type GeneralNameKind int

// The nine forms of a general name.
const (
	OtherName GeneralNameKind = iota
	RFC822Name
	DNSName
	X400Address
	DirectoryName
	EDIPartyName
	URIName
	IPAddress
	RegisteredID
)

// GeneralName is one name of any form. Only the fields of its Kind are set.
// X400Address and EDIPartyName are not decoded; Raw holds them.
type GeneralName struct {
	Kind GeneralNameKind
	// Text is the value of an RFC822Name, DNSName or URIName.
	Text string
	// IP is the value of an IPAddress: 4 or 16 octets for an address, 8 or 32
	// for an address and mask in name constraints. Which length is right
	// depends on where the name is used, so check it.
	IP []byte
	// Directory is the value of a DirectoryName.
	Directory Name
	// OID is the type of an OtherName or the value of a RegisteredID.
	OID asn1.ObjectIdentifier
	// Value is the complete encoding of the value of an OtherName.
	Value []byte
	// Raw is the received encoding of the whole name.
	Raw []byte
}

// ParseGeneralName reads one encoded GeneralName.
func ParseGeneralName(data []byte) (GeneralName, error) {
	e, err := decode(bytes.Clone(data), "general name")
	if err != nil {
		return GeneralName{}, err
	}
	return generalNameOf(e)
}

func generalNameOf(e der.Element) (GeneralName, error) {
	bad := func() error { return malformed("general name") }
	if e.Class != der.ClassContext || e.Tag > uint32(RegisteredID) {
		return GeneralName{}, bad()
	}
	g := GeneralName{Kind: GeneralNameKind(e.Tag), Raw: e.Raw}
	switch g.Kind {
	case OtherName:
		f, err := fields(e, 2, "other name")
		if err != nil || len(f) != 2 || !f[1].IsContext(0) {
			return GeneralName{}, bad()
		}
		if g.OID, err = oidOf(f[0]); err != nil {
			return GeneralName{}, bad()
		}
		v, err := f[1].Explicit()
		if err != nil {
			return GeneralName{}, derError("other name", err)
		}
		g.Value = v.Raw
	case RFC822Name, DNSName, URIName:
		if e.Constructed {
			return GeneralName{}, bad()
		}
		// IA5String.
		for _, c := range e.Content {
			if c >= utf8.RuneSelf {
				return GeneralName{}, bad()
			}
		}
		g.Text = string(e.Content)
	case DirectoryName:
		v, err := e.Explicit()
		if err != nil {
			return GeneralName{}, derError("directory name", err)
		}
		if g.Directory, err = nameOf(v); err != nil {
			return GeneralName{}, err
		}
	case IPAddress:
		switch {
		case e.Constructed:
			return GeneralName{}, bad()
		case len(e.Content) != 4 && len(e.Content) != 8 && len(e.Content) != 16 && len(e.Content) != 32:
			return GeneralName{}, bad()
		}
		g.IP = e.Content
	case RegisteredID:
		var err error
		if g.OID, err = e.OID(); err != nil {
			return GeneralName{}, bad()
		}
	case X400Address, EDIPartyName:
		if !e.Constructed {
			return GeneralName{}, bad()
		}
	}
	return g, nil
}

// generalNamesOf reads the content of a GeneralNames SEQUENCE, under whatever
// tag it carries. RFC 5280 4.2.1.6 requires at least one name.
func generalNamesOf(e der.Element) ([]GeneralName, error) {
	list, err := fields(e, maxListEntries, "general names")
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, malformed("general names: empty")
	}
	out := make([]GeneralName, len(list))
	for i, item := range list {
		if out[i], err = generalNameOf(item); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Match reports whether two names are equal by the practical form of the
// RFC 5280 7.1 rules: the same attribute types in the same relative names,
// string values compared without regard to case, string type, outer white
// space or runs of inner white space, and other values octet for octet. It does
// not apply the whole of RFC 4518 string preparation, so names that differ only
// by that mapping do not match.
func (n Name) Match(other Name) bool {
	if len(n.RDNs) != len(other.RDNs) {
		return false
	}
	for i, a := range n.RDNs {
		// The same octets need no preparation: an issuer name is most often a
		// copy of the subject's.
		if !slices.EqualFunc(a, other.RDNs[i], sameAttribute) && !matchRDN(a, other.RDNs[i]) {
			return false
		}
	}
	return true
}

type attributeKey struct {
	oid, value string
}

func keysOf(r RDN) []attributeKey {
	out := make([]attributeKey, len(r))
	for i, a := range r {
		out[i] = attributeKey{a.Type.String(), "b" + string(a.Value)}
		e, err := parseOptions.Decode(a.Value)
		if err != nil {
			continue
		}
		s, err := e.Text()
		// A replacement character may stand for different broken input.
		if err != nil || !utf8.ValidString(s) || strings.ContainsRune(s, utf8.RuneError) {
			continue
		}
		out[i].value = "s" + foldCase(strings.Join(strings.Fields(s), " "))
	}
	slices.SortFunc(out, func(a, b attributeKey) int {
		if c := strings.Compare(a.oid, b.oid); c != 0 {
			return c
		}
		return strings.Compare(a.value, b.value)
	})
	return out
}

func sameAttribute(a, b AttributeTypeAndValue) bool {
	return a.Type.Equal(b.Type) && bytes.Equal(a.Value, b.Value)
}

// appendPlainKey appends the value of the attribute key that keysOf makes, for
// the usual case: a primitive UTF8String, PrintableString or IA5String of
// ASCII with a length of one octet. It reports whether value is one.
func appendPlainKey(out, value []byte) ([]byte, bool) {
	if len(value) < 2 || int(value[1]) != len(value)-2 || value[1] >= 0x80 {
		return out, false
	}
	switch uint32(value[0]) {
	case der.TagUTF8String, der.TagPrintableString, der.TagIA5String:
	default:
		return out, false
	}
	start := len(out)
	out = append(out, 's')
	space := false
	for _, c := range value[2:] {
		switch {
		case c >= utf8.RuneSelf:
			return out[:start], false
		case c == ' ' || c-'\t' <= '\r'-'\t':
			// The ASCII white space of strings.Fields.
			space = len(out) > start+1
			continue
		case c-'A' <= 'Z'-'A':
			c += 'a' - 'A'
		}
		if space {
			out, space = append(out, ' '), false
		}
		out = append(out, c)
	}
	return out, true
}

func foldCase(s string) string { return strings.ToLower(strings.ToUpper(s)) }

func matchRDN(a, b RDN) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 1 {
		if !a[0].Type.Equal(b[0].Type) {
			return false
		}
		var roomA, roomB [130]byte
		x, plainA := appendPlainKey(roomA[:0], a[0].Value)
		y, plainB := appendPlainKey(roomB[:0], b[0].Value)
		if plainA && plainB {
			return bytes.Equal(x, y)
		}
	}
	return slices.Equal(keysOf(a), keysOf(b))
}
