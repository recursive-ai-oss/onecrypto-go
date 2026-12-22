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
	bad := malformed("general name")
	if e.Class != der.ClassContext || e.Tag > uint32(RegisteredID) {
		return GeneralName{}, bad
	}
	g := GeneralName{Kind: GeneralNameKind(e.Tag), Raw: e.Raw}
	switch g.Kind {
	case OtherName:
		f, err := fields(e, 2, "other name")
		if err != nil || len(f) != 2 || !f[1].IsContext(0) {
			return GeneralName{}, bad
		}
		if g.OID, err = oidOf(f[0]); err != nil {
			return GeneralName{}, bad
		}
		v, err := f[1].Explicit()
		if err != nil {
			return GeneralName{}, derError("other name", err)
		}
		g.Value = v.Raw
	case RFC822Name, DNSName, URIName:
		if e.Constructed {
			return GeneralName{}, bad
		}
		// IA5String.
		for _, c := range e.Content {
			if c >= utf8.RuneSelf {
				return GeneralName{}, bad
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
			return GeneralName{}, bad
		case len(e.Content) != 4 && len(e.Content) != 8 && len(e.Content) != 16 && len(e.Content) != 32:
			return GeneralName{}, bad
		}
		g.IP = e.Content
	case RegisteredID:
		var err error
		if g.OID, err = e.OID(); err != nil {
			return GeneralName{}, bad
		}
	case X400Address, EDIPartyName:
		if !e.Constructed {
			return GeneralName{}, bad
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
		if !matchRDN(a, other.RDNs[i]) {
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

func foldCase(s string) string { return strings.ToLower(strings.ToUpper(s)) }

func matchRDN(a, b RDN) bool {
	return len(a) == len(b) && slices.Equal(keysOf(a), keysOf(b))
}
