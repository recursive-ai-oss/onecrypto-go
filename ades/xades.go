package ades

// The XAdES qualifying properties (EN 319 132-1 sections 4 and 5).

import (
	"crypto"
	_ "crypto/sha1" // registered to check existing signatures only
	_ "crypto/sha256"
	_ "crypto/sha3"
	_ "crypto/sha512"
	"encoding/base64"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/xmldsig"
)

const (
	nsXAdES    = "http://uri.etsi.org/01903/v1.3.2#"
	nsXAdES141 = "http://uri.etsi.org/01903/v1.4.1#"
	// TypeSignedProperties is the Type of the reference that signs the signed
	// properties (EN 319 132-1 section 4.4.2).
	TypeSignedProperties = "http://uri.etsi.org/01903#SignedProperties"
)

func isXA(e xmldsig.Element, local string) bool { return isName(e, nsXAdES, local) }

func isName(e xmldsig.Element, space, local string) bool {
	n := e.Name()
	return n.Space == space && n.Local == local
}

func childrenNamed(e xmldsig.Element, space, local string) []xmldsig.Element {
	var out []xmldsig.Element
	for _, c := range e.Children() {
		if isName(c, space, local) {
			out = append(out, c)
		}
	}
	return out
}

// descend follows a path of XAdES elements, taking the first of each.
func descend(e xmldsig.Element, path ...string) xmldsig.Element {
	for _, p := range path {
		e, _ = e.Child(nsXAdES, p)
	}
	return e
}

func text(e xmldsig.Element) string { return strings.Trim(e.Text(), " \t\r\n") }

// binaryValue reads base64Binary text.
func binaryValue(e xmldsig.Element) ([]byte, error) {
	s := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, e.Text())
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, formatError("malformed base64")
	}
	return b, nil
}

var digestURIs = []struct {
	uri  string
	hash crypto.Hash
}{
	{"http://www.w3.org/2001/04/xmlenc#sha256", crypto.SHA256},
	{"http://www.w3.org/2001/04/xmldsig-more#sha384", crypto.SHA384},
	{"http://www.w3.org/2001/04/xmlenc#sha512", crypto.SHA512},
	{"http://www.w3.org/2001/04/xmldsig-more#sha224", crypto.SHA224},
	{"http://www.w3.org/2007/05/xmldsig-more#sha3-256", crypto.SHA3_256},
	{"http://www.w3.org/2007/05/xmldsig-more#sha3-384", crypto.SHA3_384},
	{"http://www.w3.org/2007/05/xmldsig-more#sha3-512", crypto.SHA3_512},
	{xmldsig.Namespace + "sha1", crypto.SHA1},
}

func digestURI(h crypto.Hash) string {
	for _, d := range digestURIs {
		if d.hash == h {
			return d.uri
		}
	}
	return ""
}

func digestHash(uri string) crypto.Hash {
	for _, d := range digestURIs {
		if d.uri == uri {
			return d.hash
		}
	}
	return 0
}

// certRef is one Cert of SigningCertificateV2 or of the older
// SigningCertificate.
type certRef struct {
	hash   crypto.Hash
	digest []byte
}

// properties is the qualifying properties of one signature.
type properties struct {
	qualifying xmldsig.Element
	signed     xmldsig.Element
	unsigned   xmldsig.Element // UnsignedSignatureProperties
	hasOther   bool            // UnsignedProperties without UnsignedSignatureProperties
}

// readProperties finds the qualifying properties directly incorporated into a
// signature. A signature without any has a zero result and no error.
func readProperties(sig xmldsig.Element) (properties, error) {
	var p properties
	var all []xmldsig.Element
	for _, o := range childrenNamed(sig, xmldsig.Namespace, "Object") {
		all = append(all, childrenNamed(o, nsXAdES, "QualifyingProperties")...)
	}
	// EN 319 132-1 section 4.4.1: at most one.
	if len(all) == 0 {
		return p, nil
	}
	if len(all) > 1 {
		return p, formatError("several QualifyingProperties in one signature")
	}
	p.qualifying = all[0]
	id, _ := sig.Attr("", "Id")
	if target, _ := p.qualifying.Attr("", "Target"); target != "#"+id && (id != "" || target != "") {
		return p, formatError("the QualifyingProperties are for another signature")
	}
	signed := childrenNamed(p.qualifying, nsXAdES, "SignedProperties")
	unsigned := childrenNamed(p.qualifying, nsXAdES, "UnsignedProperties")
	if len(signed) != 1 || len(unsigned) > 1 {
		return p, formatError("malformed QualifyingProperties")
	}
	p.signed = signed[0]
	if len(unsigned) == 1 {
		list := childrenNamed(unsigned[0], nsXAdES, "UnsignedSignatureProperties")
		if len(list) > 1 {
			return p, formatError("several UnsignedSignatureProperties")
		}
		if len(list) == 1 {
			p.unsigned = list[0]
		} else {
			p.hasOther = true
		}
	}
	return p, nil
}

// signingCertificates returns the references to certificates, the first being
// that of the signer (EN 319 132-1 section 5.2.2).
func (p properties) signingCertificates() ([]certRef, error) {
	ssp := descend(p.signed, "SignedSignatureProperties")
	list := childrenNamed(ssp, nsXAdES, "SigningCertificateV2")
	list = append(list, childrenNamed(ssp, nsXAdES, "SigningCertificate")...)
	if len(list) == 0 {
		return nil, nil
	}
	if len(list) > 1 {
		return nil, formatError("several signing certificate properties")
	}
	var out []certRef
	for _, c := range childrenNamed(list[0], nsXAdES, "Cert") {
		d := descend(c, "CertDigest")
		method, _ := d.Child(xmldsig.Namespace, "DigestMethod")
		value, _ := d.Child(xmldsig.Namespace, "DigestValue")
		uri, _ := method.Attr("", "Algorithm")
		digest, err := binaryValue(value)
		if err != nil {
			return nil, err
		}
		out = append(out, certRef{digestHash(uri), digest})
		if len(out) > maxCertificates {
			return nil, limited("certificate reference count")
		}
	}
	if len(out) == 0 {
		return nil, formatError("empty signing certificate property")
	}
	return out, nil
}

// report copies what the signed properties claim into s.
func (p properties) report(s *XAdESSignature) {
	ssp := descend(p.signed, "SignedSignatureProperties")
	if t, err := time.Parse(time.RFC3339Nano, text(descend(ssp, "SigningTime"))); err == nil {
		s.SigningTime = t
	}
	for _, name := range []string{"SignerRoleV2", "SignerRole"} {
		roles := descend(ssp, name, "ClaimedRoles")
		for _, r := range childrenNamed(roles, nsXAdES, "ClaimedRole") {
			s.ClaimedRoles = append(s.ClaimedRoles, text(r))
		}
	}
	id := descend(ssp, "SignaturePolicyIdentifier")
	s.SignaturePolicyID = text(descend(id, "SignaturePolicyId", "SigPolicyId", "Identifier"))
	s.SignaturePolicyImplied = !descend(id, "SignaturePolicyImplied").IsZero()
	sdop := descend(p.signed, "SignedDataObjectProperties")
	for _, c := range childrenNamed(sdop, nsXAdES, "CommitmentTypeIndication") {
		s.CommitmentTypes = append(s.CommitmentTypes, text(descend(c, "CommitmentTypeId", "Identifier")))
	}
}
