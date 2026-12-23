package validate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
)

var (
	oidSubjectKeyID      = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidKeyUsage          = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidSubjectAltName    = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidIssuerAltName     = asn1.ObjectIdentifier{2, 5, 29, 18}
	oidBasicConstraints  = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidNameConstraints   = asn1.ObjectIdentifier{2, 5, 29, 30}
	oidCRLDP             = asn1.ObjectIdentifier{2, 5, 29, 31}
	oidPolicies          = asn1.ObjectIdentifier{2, 5, 29, 32}
	oidAnyPolicy         = asn1.ObjectIdentifier{2, 5, 29, 32, 0}
	oidPolicyMappings    = asn1.ObjectIdentifier{2, 5, 29, 33}
	oidAuthorityKeyID    = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidPolicyConstraints = asn1.ObjectIdentifier{2, 5, 29, 36}
	oidExtKeyUsage       = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidFreshestCRL       = asn1.ObjectIdentifier{2, 5, 29, 46}
	oidInhibitAnyPolicy  = asn1.ObjectIdentifier{2, 5, 29, 54}
	oidAIA               = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	oidOCSPNoCheck       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}
	oidAnyExtKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 37, 0}
	oidServerAuth        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidOCSPSigning       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}
	oidEmailAddress      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
	oidCommonName        = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidSmtpUTF8          = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 9}
)

// processed lists the extensions the validator acts on; any other critical one
// fails the path (RFC 5280 6.1.4 (o), 6.1.5 (f)).
var processed = []asn1.ObjectIdentifier{
	oidSubjectKeyID, oidKeyUsage, oidSubjectAltName, oidIssuerAltName, oidBasicConstraints,
	oidNameConstraints, oidCRLDP, oidPolicies, oidPolicyMappings, oidAuthorityKeyID,
	oidPolicyConstraints, oidExtKeyUsage, oidInhibitAnyPolicy, oidOCSPNoCheck,
}

// certInfo is the decoded extensions of a certificate.
type certInfo struct {
	bc       *pkix.BasicConstraints
	ku       uint32
	hasKU    bool
	eku      []asn1.ObjectIdentifier
	san      []pkix.GeneralName
	nc       *pkix.NameConstraints
	policies []pkix.PolicyInformation
	mappings []pkix.PolicyMapping
	pc       *pkix.PolicyConstraints
	inhibit  *int
	crldp    []pkix.DistributionPoint
	akid     *pkix.AuthorityKeyID
	skid     []byte
	// broken names the extensions that did not decode.
	broken []asn1.ObjectIdentifier
}

var emptyInfo = &certInfo{}

// read decodes the extensions once. A bare anchor has none.
func (n *node) read() *certInfo {
	if n.info != nil {
		return n.info
	}
	if n.cert == nil {
		return emptyInfo
	}
	x, i := n.cert.Extensions, &certInfo{}
	note := func(id asn1.ObjectIdentifier, err error) {
		if err != nil {
			i.broken = append(i.broken, id)
		}
	}
	var err error
	i.bc, err = x.BasicConstraints()
	note(oidBasicConstraints, err)
	usage, present, err := x.KeyUsage()
	i.ku, i.hasKU = uint32(usage), present
	note(oidKeyUsage, err)
	i.eku, err = x.ExtendedKeyUsage()
	note(oidExtKeyUsage, err)
	i.san, err = x.SubjectAltNames()
	note(oidSubjectAltName, err)
	_, err = x.IssuerAltNames()
	note(oidIssuerAltName, err)
	i.nc, err = x.NameConstraints()
	note(oidNameConstraints, err)
	i.policies, err = x.Policies()
	note(oidPolicies, err)
	i.mappings, err = x.PolicyMappings()
	note(oidPolicyMappings, err)
	i.pc, err = x.PolicyConstraints()
	note(oidPolicyConstraints, err)
	i.inhibit, err = x.InhibitAnyPolicy()
	note(oidInhibitAnyPolicy, err)
	i.crldp, err = x.CRLDistributionPoints()
	note(oidCRLDP, err)
	i.akid, err = x.AuthorityKeyID()
	note(oidAuthorityKeyID, err)
	i.skid, err = x.SubjectKeyID()
	note(oidSubjectKeyID, err)
	_, err = x.AuthorityInfoAccess()
	note(oidAIA, err)
	_, err = x.FreshestCRL()
	note(oidFreshestCRL, err)
	_, err = x.OCSPNoCheck()
	note(oidOCSPNoCheck, err)
	n.info = i
	return i
}

// has reports whether all the bits of usage are allowed.
func (i *certInfo) has(usage uint32) bool { return !i.hasKU || i.ku&usage == usage }

func (i *certInfo) isCA() bool     { return i.bc != nil && i.bc.CA }
func (i *certInfo) mayIssue() bool { return i.isCA() && i.has(1<<5) }

func (i *certInfo) allowsPurpose(purpose asn1.ObjectIdentifier) bool {
	return i.eku == nil || slices.ContainsFunc(i.eku, purpose.Equal) || slices.ContainsFunc(i.eku, oidAnyExtKeyUsage.Equal)
}

// check runs RFC 5280 6.1 over path, target first and anchor last.
func (e *engine) check(path []*node, req request) *attempt {
	o := &e.o
	a := &attempt{path: path, revocation: make([]Revocation, len(path))}
	n := len(path) - 1
	anchor := path[n]
	at := o.Time.Truncate(time.Second)

	policies := newPolicyState(n, e, n > 0 && len(path[n-1].read().policies) > 0)
	if !req.nested {
		policies.apply(o)
	}
	var constraints []*pkix.NameConstraints
	budget := e.limits.MaxNameChecks
	maxPathLength := n
	intermediates := 0

	if anchor.cert != nil {
		info := anchor.read()
		if n > 0 && !anchor.issuesWithoutCA && !info.isCA() && (info.bc != nil || anchor.cert.Version == 3) {
			a.fail(RuleBasicConstraints, n, "RFC 5280 6.1.4 (k)", "the trust anchor is not a certification authority")
		}
		if !o.IgnoreAnchorValidity && (at.Before(anchor.cert.NotBefore) || at.After(anchor.cert.NotAfter)) {
			a.fail(RuleValidity, n, "RFC 5937 3", "the trust anchor is not valid at the reference time")
		}
		if len(info.broken) > 0 {
			a.fail(RuleStructure, n, "RFC 5280 4.2", "an extension of the trust anchor cannot be read")
		}
		if !o.IgnoreAnchorNameConstraints {
			if info.nc != nil {
				constraints = append(constraints, info.nc)
			}
			if slices.ContainsFunc(info.broken, oidNameConstraints.Equal) {
				a.fail(RuleNameConstraints, n, "RFC 5937 3", "the name constraints of the trust anchor cannot be read")
			}
		}
		if o.AnchorPolicyConstraints {
			policies.anchor(info)
		}
		if info.bc != nil && info.bc.PathLen != nil {
			maxPathLength = min(maxPathLength, *info.bc.PathLen)
		}
		if o.StrictAnchor {
			e.anchorStructure(a, anchor, n)
		}
	}

	for p := n - 1; p >= 0; p-- {
		cur, issuer := path[p], path[p+1]
		c, info := cur.cert, cur.read()
		last := p == 0
		selfIssued := c.SelfIssued()

		sig := e.certSignature(cur, issuer)
		switch {
		case sig.err == nil:
			for _, d := range sig.flagged {
				a.add(RuleAlgorithm, Warned, p, d.Reference, d.Reason)
			}
		case errors.Is(sig.err, errs.ErrLimit):
			a.add(RuleLimit, Undecided, p, "RFC 4158 3", "the signature was not checked")
		case errors.Is(sig.err, errs.ErrPolicy) || errors.Is(sig.err, errs.ErrUnsupported):
			a.fail(RuleAlgorithm, p, "RFC 5280 6.1.3 (a)(1)", sig.err.Error())
		default:
			a.fail(RuleSignature, p, "RFC 5280 6.1.3 (a)(1)", sig.err.Error())
		}
		// The signer of revocation data, the target of a nested validation, is
		// judged at the time it signed, by authorisedSigner.
		if !(req.nested && last) && (at.Before(c.NotBefore) || at.After(c.NotAfter)) {
			a.fail(RuleValidity, p, "RFC 5280 6.1.3 (a)(2)", "not valid at the reference time")
		}
		if !c.Issuer.Match(issuer.name) {
			a.fail(RuleIssuerName, p, "RFC 5280 6.1.3 (a)(4)", "the issuer name is not the subject of the issuer")
		}
		e.structure(a, cur, p)

		if len(constraints) > 0 && (last || !selfIssued) {
			e.checkNames(a, p, cur, constraints, &budget)
		}
		policies.certificate(a, p, info, last, selfIssued)

		for _, x := range c.Extensions {
			if x.Critical && !slices.ContainsFunc(processed, x.ID.Equal) {
				a.fail(RuleCriticalExtension, p, "RFC 5280 6.1.4 (o)", "critical extension "+x.ID.String()+" is not processed")
			}
		}
		if len(o.ExtKeyUsage) > 0 && !req.nested && !info.allowsPurpose(o.ExtKeyUsage) {
			a.fail(RuleExtKeyUsage, p, "RFC 5280 4.2.1.12", "the extended key usage does not allow the purpose")
		}
		if last {
			break
		}

		if slices.ContainsFunc(info.broken, oidNameConstraints.Equal) {
			a.fail(RuleNameConstraints, p, "RFC 5280 6.1.4 (g)", "the name constraints cannot be read")
		}
		if info.nc != nil {
			constraints = append(constraints, info.nc)
		}
		// RFC 5280 6.1.4 (k).
		if c.Version != 3 || !info.isCA() {
			a.fail(RuleBasicConstraints, p, "RFC 5280 6.1.4 (k)", "not a certification authority")
		}
		// (l) and (m).
		if !selfIssued {
			intermediates++
			if maxPathLength == 0 {
				a.fail(RulePathLength, p, "RFC 5280 6.1.4 (l)", "the path is longer than a constraint allows")
			} else {
				maxPathLength--
			}
		}
		if info.bc != nil && info.bc.PathLen != nil {
			maxPathLength = min(maxPathLength, *info.bc.PathLen)
		}
		if !info.has(1 << 5) {
			a.fail(RuleKeyUsage, p, "RFC 5280 6.1.4 (n)", "the key usage does not allow signing certificates")
		}
	}
	if n > 0 {
		policies.finish(a, path[0].read())
		if !req.nested && o.MaxIntermediates != nil && intermediates > *o.MaxIntermediates {
			a.fail(RulePathLength, -1, "RFC 5280 6.1", "more intermediates than allowed")
		}
		a.policies = policies.result
	}

	if !req.nested {
		e.usage(a, path)
	}
	e.revocationStatus(a, req)
	return a
}

// usage applies what the caller asks of the target and the profile.
func (e *engine) usage(a *attempt, path []*node) {
	o := &e.o
	target := path[0]
	if target.cert == nil {
		return
	}
	info := target.read()
	if o.KeyUsage != 0 && !info.has(uint32(o.KeyUsage)) {
		a.fail(RuleKeyUsage, 0, "RFC 5280 4.2.1.3", "the key usage does not include what is required")
	}
	// Above an anchor target there is no path, so ask it directly.
	if len(path) == 1 && len(o.ExtKeyUsage) > 0 && !info.allowsPurpose(o.ExtKeyUsage) {
		a.fail(RuleExtKeyUsage, 0, "RFC 5280 4.2.1.12", "the extended key usage does not allow the purpose")
	}
	if o.ServerName != "" && !matchHost(info.san, o.ServerName) {
		a.fail(RuleHostName, 0, "RFC 9525 6", "no subject alternative name matches the server name")
	}
	if o.WebPKI != nil {
		e.webPKI(a, path, *o.WebPKI)
	}
}

func (e *engine) webPKI(a *attempt, path []*node, w WebPKI) {
	n := len(path) - 1
	const br = "CA/Browser Forum Baseline Requirements"
	if w.ServerAuth || w.Baseline {
		for p := range path {
			if p == n && n > 0 {
				break
			}
			if !path[p].read().allowsPurpose(oidServerAuth) {
				a.fail(RuleExtKeyUsage, p, "RFC 5280 4.2.1.12", "server authentication is not allowed")
			}
		}
	}
	target := path[0]
	info := target.read()
	if w.CommonNameInSAN {
		for _, cn := range commonNames(target.cert.Subject) {
			if !sanHolds(info.san, cn) {
				a.fail(RuleProfile, 0, br, "a common name is not in the subject alternative name")
			}
		}
	}
	if !w.Baseline {
		return
	}
	for p, m := range path {
		c := m.cert
		if c == nil {
			continue
		}
		key, err := m.key.Key()
		if err != nil {
			a.fail(RuleProfile, p, br, "the key type is not allowed")
			continue
		}
		switch k := key.(type) {
		case *rsa.PublicKey:
			if bits := k.N.BitLen(); bits < 2048 || bits%8 != 0 {
				a.fail(RuleProfile, p, br, "the RSA modulus size is not allowed")
			}
		case *ecdsa.PublicKey:
			if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() && k.Curve != elliptic.P521() {
				a.fail(RuleProfile, p, br, "the curve is not allowed")
			}
		default:
			a.fail(RuleProfile, p, br, "the key type is not allowed")
		}
		san, hasSAN := c.Extension(oidSubjectAltName)
		if p < n && hasSAN && san.Critical && len(c.Subject.RDNs) > 0 {
			a.fail(RuleProfile, p, br, "the subject alternative name is critical although the subject is not empty")
		}
		if x, ok := c.Extension(oidAIA); ok && x.Critical {
			a.fail(RuleProfile, p, br, "authority information access is critical")
		}
	}
	if !slices.ContainsFunc(info.san, func(g pkix.GeneralName) bool { return g.Kind == pkix.DNSName || g.Kind == pkix.IPAddress }) {
		a.fail(RuleProfile, 0, br, "no DNS name or IP address in the subject alternative name")
	}
	if info.isCA() || info.hasKU && info.ku&(1<<5|1<<6) != 0 {
		a.fail(RuleProfile, 0, br, "the server certificate can sign certificates or revocation lists")
	}
	if x, ok := target.cert.Extension(oidExtKeyUsage); !ok || x.Critical ||
		!slices.ContainsFunc(info.eku, oidServerAuth.Equal) || slices.ContainsFunc(info.eku, oidAnyExtKeyUsage.Equal) {
		a.fail(RuleExtKeyUsage, 0, br, "the server certificate needs a non-critical extended key usage naming server authentication")
	}
	if root := path[n]; root.cert != nil && n > 0 {
		ri := root.read()
		if ri.eku != nil {
			a.fail(RuleProfile, n, br, "a root carries an extended key usage")
		}
		if k := ri.akid; k != nil && (k.Issuer != nil || k.KeyID == nil || ri.skid != nil && string(k.KeyID) != string(ri.skid)) {
			a.fail(RuleProfile, n, br, "the authority key identifier of a root does not repeat its own")
		}
	}
}

func commonNames(n pkix.Name) []string {
	var out []string
	for _, r := range n.RDNs {
		for _, at := range r {
			if at.Type.Equal(oidCommonName) {
				s, err := at.Text()
				if err != nil {
					s = string(at.Value)
				}
				out = append(out, s)
			}
		}
	}
	return out
}

// anchorStructure holds an anchor to the form of a CA certificate.
func (e *engine) anchorStructure(a *attempt, m *node, p int) {
	c, info := m.cert, m.read()
	const ref = "RFC 5280 4"
	if c.Version != 3 || !info.isCA() {
		a.fail(RuleBasicConstraints, p, ref, "the trust anchor is not a version 3 CA certificate")
	}
	for _, x := range c.Extensions {
		if x.Critical && !slices.ContainsFunc(processed, x.ID.Equal) {
			a.fail(RuleCriticalExtension, p, ref, "critical extension "+x.ID.String()+" is not processed")
		}
	}
	// A target that is itself the anchor is still a certificate asked about.
	e.strictRules(a, m, p, p != 0)
}

// structure checks how a certificate is written.
func (e *engine) structure(a *attempt, m *node, p int) {
	c, info := m.cert, m.read()
	const ref = "RFC 5280 4"
	if len(info.broken) > 0 {
		a.fail(RuleStructure, p, "RFC 5280 4.2", "extension "+info.broken[0].String()+" cannot be read")
	}
	if len(c.Extensions.Duplicates()) > 0 {
		a.fail(RuleStructure, p, "RFC 5280 4.2", "an extension occurs twice")
	}
	if c.Version != 3 && len(c.Extensions) > 0 {
		a.fail(RuleStructure, p, "RFC 5280 4.1.2.9", "extensions outside version 3")
	}
	if c.Version == 1 && (c.IssuerUniqueID != nil || c.SubjectUniqueID != nil) {
		a.fail(RuleStructure, p, "RFC 5280 4.1.2.8", "unique identifiers in version 1")
	}
	if c.NotAfter.Before(c.NotBefore) {
		a.fail(RuleStructure, p, ref, "the validity period ends before it starts")
	}
	if !e.o.LenientStructure {
		e.strictRules(a, m, p, false)
	}
}

func (e *engine) strictRules(a *attempt, m *node, p int, anchor bool) {
	c, info := m.cert, m.read()
	bad := func(ref, why string) { a.fail(RuleStructure, p, "RFC 5280 "+ref, why) }
	critical := func(id asn1.ObjectIdentifier) (present, crit bool) {
		x, ok := c.Extension(id)
		return ok, x.Critical
	}
	if len(c.Issuer.RDNs) == 0 {
		bad("4.1.2.4", "the issuer name is empty")
	}
	if !anchor && (c.SerialNumber.Sign() <= 0 || c.SerialNumber.BitLen() > 159) {
		bad("4.1.2.2", "the serial number is not positive or too long")
	}
	_, sanCritical := critical(oidSubjectAltName)
	if len(c.Subject.RDNs) == 0 && (!sanCritical || info.isCA()) {
		bad("4.1.2.6", "an empty subject needs a critical subject alternative name, and a CA a subject")
	}
	if present, _ := critical(oidSubjectAltName); present && len(info.san) == 0 {
		bad("4.2.1.6", "an empty subject alternative name")
	}
	for _, x := range []struct {
		id  asn1.ObjectIdentifier
		ref string
	}{{oidSubjectKeyID, "4.2.1.2"}, {oidAuthorityKeyID, "4.2.1.1"}, {oidAIA, "4.2.2.1"}} {
		if _, crit := critical(x.id); crit {
			bad(x.ref, "extension "+x.id.String()+" must not be critical")
		}
	}
	for _, x := range []struct {
		id  asn1.ObjectIdentifier
		ref string
	}{{oidPolicyConstraints, "4.2.1.11"}, {oidInhibitAnyPolicy, "4.2.1.14"}} {
		if present, crit := critical(x.id); present && !crit {
			bad(x.ref, "extension "+x.id.String()+" must be critical")
		}
	}
	if info.isCA() {
		if info.skid == nil {
			bad("4.2.1.2", "a CA certificate without a subject key identifier")
		}
		if _, crit := critical(oidBasicConstraints); !crit {
			bad("4.2.1.9", "basic constraints of a CA must be critical")
		}
	}
	if !anchor && !c.SelfIssued() && (info.akid == nil || info.akid.KeyID == nil) {
		bad("4.2.1.1", "no authority key identifier")
	}
	if info.hasKU && info.ku&(1<<5) != 0 && !info.isCA() {
		bad("4.2.1.9", "keyCertSign without cA")
	}
	if info.hasKU && info.ku == 0 {
		bad("4.2.1.3", "a key usage with no bit set")
	}
	if present, crit := critical(oidNameConstraints); present && info.nc != nil {
		switch {
		case !info.isCA():
			bad("4.2.1.10", "name constraints outside a CA certificate")
		case !crit && (e.o.WebPKI == nil || !e.o.WebPKI.Baseline):
			bad("4.2.1.10", "name constraints must be critical")
		case len(info.nc.Permitted)+len(info.nc.Excluded) == 0:
			bad("4.2.1.10", "empty name constraints")
		}
		for _, t := range slices.Concat(info.nc.Permitted, info.nc.Excluded) {
			if t.Minimum != 0 || t.Maximum != nil {
				bad("4.2.1.10", "a subtree with minimum or maximum")
			}
			if t.Base.Kind == pkix.DNSName && t.Base.Text != "" && !validHost(t.Base.Text) {
				bad("4.2.1.10", "a dNSName constraint that is not a domain name")
			}
		}
	}
	for _, g := range info.san {
		switch {
		case g.Kind == pkix.DNSName && !validDNSName(g.Text):
			bad("4.2.1.6", "a dNSName that is not a domain name")
		case g.Kind == pkix.RFC822Name && !validMailbox(g.Text):
			bad("4.2.1.6", "an rfc822Name that is not a mailbox")
		case g.Kind == pkix.IPAddress && len(g.IP) != 4 && len(g.IP) != 16:
			bad("4.2.1.6", "an iPAddress of the wrong length")
		}
	}
	// RFC 8410 5, and the post-quantum signature profiles: a signature key
	// cannot agree or encrypt.
	if signatureOnly(m.key) && info.hasKU && info.ku&(1<<2|1<<3|1<<4) != 0 {
		a.fail(RuleStructure, p, "RFC 8410 5", "a signature key with a key usage for encryption")
	}
	seen := map[string]bool{}
	for _, q := range info.policies {
		if seen[q.ID.String()] {
			a.fail(RulePolicy, p, "RFC 5280 4.2.1.4", "a certificate policy occurs twice")
		}
		seen[q.ID.String()] = true
	}
}

// signatureOnly reports whether the key can do nothing but sign: Ed25519,
// Ed448, ML-DSA and SLH-DSA.
func signatureOnly(k pkix.PublicKeyInfo) bool {
	if t := k.KeyType(); t == pkix.KeyEd25519 || t == pkix.KeyEd448 {
		return true
	}
	id := k.Algorithm.Algorithm
	return len(id) == 9 && id[:8].Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3}) && id[8] >= 17 && id[8] <= 31
}

// validHost reports whether s is a domain name in the preferred syntax of
// RFC 1034 3.5 as relaxed by RFC 1123 2.1.
func validHost(s string) bool {
	if s == "" || len(s) > 253 || !utf8.ValidString(s) {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func validDNSName(s string) bool { return validHost(strings.TrimPrefix(s, "*.")) }

func validMailbox(s string) bool {
	i := strings.LastIndexByte(s, '@')
	if i < 1 || !validHost(s[i+1:]) || strings.Count(s, "@") != 1 && s[0] != '"' {
		return false
	}
	for j := range i {
		if s[j] <= ' ' || s[j] >= 0x7f {
			return false
		}
	}
	return true
}
