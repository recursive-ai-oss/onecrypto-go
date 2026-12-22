package xmldsig

import (
	"crypto"
	"slices"
	"strings"

	"recursiveai.org/go/onecrypto/internal/xmltree"
)

// The structure of a Signature element (XML Signature 1.1 section 4).

type hashID = crypto.Hash

// RFC 9231 section 2.3.9 makes SHA-256 the default with parameters.
const defaultPSSHash = crypto.SHA256

type transform struct {
	node      *xmltree.Node
	algorithm string
	// method is set for the canonicalization transforms.
	method xmltree.Method
}

type reference struct {
	node         *xmltree.Node
	id, uri, typ string
	transforms   []transform
	digestMethod string
	hash         hashID
	value        []byte
	valueNode    *xmltree.Node
}

type signature struct {
	node, signedInfo *xmltree.Node
	id               string
	c14n             string
	method           xmltree.Method
	algorithm        string
	scheme           scheme
	references       []*reference
	value            []byte
	valueNode        *xmltree.Node
	keyInfo          *xmltree.Node
	objects          []*xmltree.Node
}

// ruleError is a failed check: its short name, the clause it comes from and the
// detail.
type ruleError struct {
	rule, clause string
	err          error
}

func (e *ruleError) Error() string { return e.err.Error() }

func broken(rule, clause, msg string) *ruleError {
	return &ruleError{rule, clause, formatError(msg)}
}

func children(n *xmltree.Node) ([]*xmltree.Node, *ruleError) {
	var out []*xmltree.Node
	for _, c := range n.Children {
		switch c.Kind {
		case xmltree.ElementNode:
			out = append(out, c)
		case xmltree.TextNode:
			if strings.Trim(c.Data, " \t\r\n") != "" {
				return nil, broken("structure", "XML Signature 1.1 section 4", "unexpected text in the signature")
			}
		}
	}
	return out, nil
}

func attribute(n *xmltree.Node, local string) (string, bool) {
	for _, a := range n.Attrs {
		if a.Space == "" && a.Local == local {
			return a.Value, true
		}
	}
	return "", false
}

// value reads the base64 text of an element without child elements. Comments do
// not split it.
func value(n *xmltree.Node) ([]byte, *ruleError) {
	var b strings.Builder
	for _, c := range n.Children {
		switch c.Kind {
		case xmltree.ElementNode:
			return nil, broken("structure", "XML Signature 1.1 section 4", "unexpected element in a base64 value")
		case xmltree.TextNode:
			b.WriteString(c.Data)
		}
	}
	v, err := decodeBase64(b.String())
	if err != nil {
		return nil, &ruleError{"structure", "XML Signature 1.1 section 4", err}
	}
	return v, nil
}

// prefixList reads the InclusiveNamespaces child of a canonicalization method
// or transform (Exclusive XML Canonicalization section 4).
func prefixList(n *xmltree.Node, algorithm string) ([]string, *ruleError) {
	const clause = "Exclusive XML Canonicalization section 4"
	kids, e := children(n)
	if e != nil || len(kids) == 0 {
		return nil, e
	}
	k := kids[0]
	if len(kids) != 1 || k.Space != ExclusiveC14N || k.Local != "InclusiveNamespaces" ||
		algorithm != ExclusiveC14N && algorithm != ExclusiveWithComments {
		return nil, broken("structure", clause, "unexpected content in a canonicalization method")
	}
	list, _ := attribute(k, "PrefixList")
	if len(list) > maxURILength {
		return nil, &ruleError{"limits", clause, limited("InclusiveNamespaces prefix list")}
	}
	return strings.Fields(list), nil
}

func (v *verifier) canonicalization(n *xmltree.Node) (string, xmltree.Method, *ruleError) {
	const clause = "XML Signature 1.1 section 6.5"
	uri, _ := attribute(n, "Algorithm")
	if _, err := method(uri, nil); err != nil {
		return uri, xmltree.Method{}, &ruleError{"canonicalization", clause, err}
	}
	prefixes, e := prefixList(n, uri)
	if e != nil {
		return uri, xmltree.Method{}, e
	}
	if len(prefixes) > v.limits.MaxPrefixes {
		return uri, xmltree.Method{}, &ruleError{"limits", clause, limited("InclusiveNamespaces prefix")}
	}
	m, err := method(uri, prefixes)
	if err != nil {
		return uri, m, &ruleError{"canonicalization", clause, err}
	}
	return uri, m, nil
}

// filter2 accepts the one XPath Filter 2.0 transform that only removes
// signatures. Any other expression could hide what is not signed.
func filter2(n *xmltree.Node) bool {
	kids, e := children(n)
	if e != nil || len(kids) != 1 || kids[0].Space != XPathFilter2 || kids[0].Local != "XPath" {
		return false
	}
	x := kids[0]
	if f, _ := attribute(x, "Filter"); f != "subtract" {
		return false
	}
	var b strings.Builder
	for _, c := range x.Children {
		switch c.Kind {
		case xmltree.ElementNode:
			return false
		case xmltree.TextNode:
			b.WriteString(c.Data)
		}
	}
	expr := strings.Trim(b.String(), " \t\r\n")
	rest, ok := strings.CutPrefix(expr, "/descendant::")
	if !ok {
		rest, ok = strings.CutPrefix(expr, "//")
	}
	prefix, local, found := strings.Cut(rest, ":")
	if !ok || !found || local != "Signature" || prefix == "" {
		return false
	}
	space, _ := x.Lookup(prefix)
	return space == Namespace
}

func (v *verifier) parseReference(n *xmltree.Node) (*reference, *ruleError) {
	const clause = "XML Signature 1.1 section 4.4.3"
	r := &reference{node: n}
	var hasURI bool
	r.id, _ = attribute(n, "Id")
	r.uri, hasURI = attribute(n, "URI")
	r.typ, _ = attribute(n, "Type")
	kids, e := children(n)
	if e != nil {
		return r, e
	}
	if len(kids) > 0 && isDS(kids[0], "Transforms") {
		list, e := children(kids[0])
		if e != nil {
			return r, e
		}
		if len(list) == 0 {
			return r, broken("structure", clause, "empty Transforms")
		}
		if len(list) > v.limits.MaxTransforms {
			return r, &ruleError{"limits", clause, limited("transform count")}
		}
		for _, t := range list {
			if !isDS(t, "Transform") {
				return r, broken("structure", clause, "unexpected element in Transforms")
			}
			uri, _ := attribute(t, "Algorithm")
			r.transforms = append(r.transforms, transform{node: t, algorithm: uri})
		}
		kids = kids[1:]
	}
	if len(kids) != 2 || !isDS(kids[0], "DigestMethod") || !isDS(kids[1], "DigestValue") {
		return r, broken("structure", clause, "a Reference needs DigestMethod and DigestValue")
	}
	r.digestMethod, _ = attribute(kids[0], "Algorithm")
	r.valueNode = kids[1]
	if r.value, e = value(kids[1]); e != nil {
		return r, e
	}
	if !hasURI {
		return r, &ruleError{"reference", clause, unsupported("a reference without a URI is not supported")}
	}
	return r, nil
}

// checkReference applies what can be decided before anything is dereferenced.
func (v *verifier) checkReference(r *reference) *ruleError {
	const clause = "XML Signature 1.1 section 4.4.3"
	for i := range r.transforms {
		t := &r.transforms[i]
		switch t.algorithm {
		case EnvelopedSignature, Base64:
		case XPathFilter2:
			if !filter2(t.node) {
				return &ruleError{"transform", "XML Signature XPath Filter 2.0", unsupported("the XPath Filter 2.0 transform is accepted only as the subtraction of //ds:Signature")}
			}
		default:
			if _, err := method(t.algorithm, nil); err == nil {
				var e *ruleError
				if _, t.method, e = v.canonicalization(t.node); e != nil {
					return e
				}
			} else if v.opts.Transforms[t.algorithm] == nil {
				return &ruleError{"transform", clause, unsupported("transform not supported")}
			}
		}
	}
	h, ok := digestHash(r.digestMethod)
	if !ok || !h.Available() {
		return &ruleError{"digest-algorithm", "XML Signature 1.1 section 6.2", unsupported("digest algorithm not supported")}
	}
	r.hash = h
	if r.uri == "" || r.uri[0] == '#' {
		if _, err := v.p.doc.target(r.uri); err != nil {
			return &ruleError{"reference", "XML Signature 1.1 section 4.4.3.3", err}
		}
	}
	return nil
}

func (v *verifier) parseSignature(n *xmltree.Node) (*signature, *ruleError) {
	const clause = "XML Signature 1.1 section 4"
	s := &signature{node: n}
	s.id, _ = attribute(n, "Id")
	kids, e := children(n)
	if e != nil {
		return s, e
	}
	if len(kids) < 2 || !isDS(kids[0], "SignedInfo") || !isDS(kids[1], "SignatureValue") {
		return s, broken("structure", clause, "a Signature needs SignedInfo and SignatureValue")
	}
	s.signedInfo, s.valueNode = kids[0], kids[1]
	if s.value, e = value(kids[1]); e != nil {
		return s, e
	}
	rest := kids[2:]
	if len(rest) > 0 && isDS(rest[0], "KeyInfo") {
		s.keyInfo, rest = rest[0], rest[1:]
	}
	for _, o := range rest {
		if !isDS(o, "Object") {
			return s, broken("structure", clause, "unexpected element in Signature")
		}
		s.objects = append(s.objects, o)
	}

	info, e := children(s.signedInfo)
	if e != nil {
		return s, e
	}
	if len(info) < 3 || !isDS(info[0], "CanonicalizationMethod") || !isDS(info[1], "SignatureMethod") {
		return s, broken("structure", clause, "SignedInfo needs CanonicalizationMethod, SignatureMethod and Reference")
	}
	if s.c14n, s.method, e = v.canonicalization(info[0]); e != nil {
		return s, e
	}
	s.algorithm, _ = attribute(info[1], "Algorithm")
	if len(info)-2 > v.limits.MaxReferences {
		return s, &ruleError{"limits", clause, limited("reference count")}
	}
	for _, c := range info[2:] {
		if !isDS(c, "Reference") {
			return s, broken("structure", clause, "unexpected element in SignedInfo")
		}
		r, e := v.parseReference(c)
		s.references = append(s.references, r)
		if e != nil {
			return s, e
		}
	}
	s.scheme, e = signatureScheme(s.algorithm, info[1])
	return s, e
}

func signatureScheme(uri string, n *xmltree.Node) (scheme, *ruleError) {
	const clause = "XML Signature 1.1 section 6.4"
	if uri == rsaPSSParameters {
		return pssScheme(n)
	}
	for _, m := range signatureMethods {
		if m.uri != uri {
			continue
		}
		// HMACOutputLength and other parameters belong to none of these.
		if kids, e := children(n); e != nil || len(kids) != 0 {
			return scheme{}, broken("signature-algorithm", clause, "unexpected signature method parameters")
		}
		s := scheme{kind: m.kind, hash: m.hash}
		if s.kind == kindPSS {
			// RFC 9231 section 2.3.10: the salt is as long as the hash.
			s.salt = m.hash.Size()
		}
		return s, nil
	}
	return scheme{}, &ruleError{"signature-algorithm", clause, unsupported("signature algorithm not supported")}
}

// pssScheme reads RSAPSSParams (RFC 9231 section 2.3.9).
func pssScheme(n *xmltree.Node) (scheme, *ruleError) {
	const clause = "RFC 9231 section 2.3.9"
	bad := broken("signature-algorithm", clause, "malformed RSASSA-PSS parameters")
	other := &ruleError{"signature-algorithm", clause, unsupported("RSASSA-PSS parameter combination not supported")}
	s := scheme{kind: kindPSS, hash: defaultPSSHash}
	mgf, salt := hashID(0), -1
	kids, e := children(n)
	if e != nil || len(kids) > 1 {
		return s, bad
	}
	var params []*xmltree.Node
	if len(kids) == 1 {
		if kids[0].Space != more2007 || kids[0].Local != "RSAPSSParams" {
			return s, bad
		}
		if params, e = children(kids[0]); e != nil {
			return s, bad
		}
	}
	last := 0
	for _, f := range params {
		order := 0
		switch {
		case isDS(f, "DigestMethod"):
			order = 1
			uri, _ := attribute(f, "Algorithm")
			h, ok := digestHash(uri)
			if !ok {
				return s, other
			}
			s.hash = h
		case f.Space == more2007 && f.Local == "MaskGenerationFunction":
			order = 2
			if uri, ok := attribute(f, "Algorithm"); ok && uri != more2007+"MGF1" {
				return s, other
			}
			inner, e := children(f)
			if e != nil || len(inner) > 1 || len(inner) == 1 && !isDS(inner[0], "DigestMethod") {
				return s, bad
			}
			if len(inner) == 1 {
				uri, _ := attribute(inner[0], "Algorithm")
				h, ok := digestHash(uri)
				if !ok {
					return s, other
				}
				mgf = h
			}
		case f.Space == more2007 && (f.Local == "SaltLength" || f.Local == "TrailerField"):
			order = 3
			if f.Local == "TrailerField" {
				order = 4
			}
			v, ok := smallInt(f)
			switch {
			case !ok:
				return s, bad
			case order == 3:
				salt = v
			case v != 1:
				return s, other
			}
		}
		if order <= last {
			return s, bad
		}
		last = order
	}
	// crypto/rsa takes one hash for both and reads a salt length of zero as
	// "any", so neither form can be checked exactly.
	if mgf != 0 && mgf != s.hash || salt == 0 {
		return s, other
	}
	if salt < 0 {
		salt = s.hash.Size()
	}
	s.salt = salt
	return s, nil
}

func smallInt(n *xmltree.Node) (int, bool) {
	var b strings.Builder
	for _, c := range n.Children {
		if c.Kind == xmltree.ElementNode {
			return 0, false
		}
		if c.Kind == xmltree.TextNode {
			b.WriteString(c.Data)
		}
	}
	s := strings.Trim(b.String(), " \t\r\n")
	if len(s) == 0 || len(s) > 4 {
		return 0, false
	}
	v := 0
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + int(c-'0')
	}
	return v, true
}

// certificatesDER returns the X509Certificate values of KeyInfo, at most max.
// KeyInfo is only a hint, so what cannot be read is passed over.
func certificatesDER(keyInfo *xmltree.Node, max int) [][]byte {
	var out [][]byte
	if keyInfo == nil {
		return nil
	}
	for _, data := range keyInfo.Children {
		if !isDS(data, "X509Data") {
			continue
		}
		for _, c := range data.Children {
			if !isDS(c, "X509Certificate") || len(out) == max {
				continue
			}
			v, e := value(c)
			if e != nil {
				continue
			}
			if !slices.ContainsFunc(out, func(o []byte) bool { return string(o) == string(v) }) {
				out = append(out, v)
			}
		}
	}
	return out
}
