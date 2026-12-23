package pkix

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

// Key purposes (RFC 5280 4.2.1.12).
var (
	OIDServerAuth      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	OIDClientAuth      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
	OIDCodeSigning     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}
	OIDEmailProtection = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4}
	OIDTimeStamping    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
	OIDOCSPSigning     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}
)

// ValidityStep is the longest validity of certificates that start at From or
// later.
type ValidityStep struct {
	From time.Time
	Days int
}

// Profile says what an [Authority] puts into a kind of certificate. It is plain
// data: take one of the functions below and change it, or write your own.
type Profile struct {
	CA bool
	// MaxPathLen, for a CA profile, is the path length written unless the
	// issuer or the request asks for less. Nil writes none of its own.
	MaxPathLen *int
	KeyUsage   x509.KeyUsage
	// RSAKeyUsage is added for an RSA subject key.
	RSAKeyUsage         x509.KeyUsage
	ExtKeyUsage         []asn1.ObjectIdentifier
	ExtKeyUsageCritical bool
	OCSPNoCheck         bool
	// MaxDays is the longest validity. Schedule, sorted by From, overrides it
	// for certificates starting at or after a step.
	MaxDays  int
	Schedule []ValidityStep
	// RequireNames demands a subject alternative name. AllowedNames are the
	// forms it may take; with none, no names are written.
	RequireNames bool
	AllowedNames []GeneralNameKind
}

func (p Profile) maxDays(notBefore time.Time) int {
	days := p.MaxDays
	for _, s := range p.Schedule {
		if !notBefore.Before(s.From) {
			days = s.Days
		}
	}
	return days
}

func date(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }

// RootProfile is for a self-signed root: 25 years.
func RootProfile() Profile {
	return Profile{CA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, MaxDays: 9131}
}

// IntermediateProfile is for an issuing CA: 10 years.
func IntermediateProfile() Profile {
	return Profile{CA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, MaxDays: 3650}
}

// TLSServerProfile is for a TLS server, with the longest validity of the
// CA/Browser Forum TLS Baseline Requirements 6.3.2 at the date it starts.
func TLSServerProfile() Profile {
	return Profile{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []asn1.ObjectIdentifier{OIDServerAuth},
		MaxDays: 398, Schedule: []ValidityStep{{date(2026, 3, 15), 200}, {date(2027, 3, 15), 100}, {date(2029, 3, 15), 47}},
		RequireNames: true, AllowedNames: []GeneralNameKind{DNSName, IPAddress}}
}

// TLSClientProfile is for a TLS client: 398 days.
func TLSClientProfile() Profile {
	return Profile{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []asn1.ObjectIdentifier{OIDClientAuth},
		MaxDays: 398, AllowedNames: []GeneralNameKind{DNSName, RFC822Name, URIName, IPAddress}}
}

// SMIMEProfile is for signed and encrypted mail: 825 days.
func SMIMEProfile() Profile {
	return Profile{KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		RSAKeyUsage: x509.KeyUsageKeyEncipherment, ExtKeyUsage: []asn1.ObjectIdentifier{OIDEmailProtection},
		MaxDays: 825, RequireNames: true, AllowedNames: []GeneralNameKind{RFC822Name}}
}

// CodeSigningProfile is for signing code: 1185 days.
func CodeSigningProfile() Profile {
	return Profile{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []asn1.ObjectIdentifier{OIDCodeSigning}, MaxDays: 1185}
}

// OCSPSigningProfile is for a delegated OCSP responder: 90 days, not itself
// checked for revocation (RFC 6960 4.2.2.2.1).
func OCSPSigningProfile() Profile {
	return Profile{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []asn1.ObjectIdentifier{OIDOCSPSigning},
		OCSPNoCheck: true, MaxDays: 90}
}

// TimeStampingProfile is for a time-stamping authority: 15 years, with the
// critical extended key usage of RFC 3161 2.3.
func TimeStampingProfile() Profile {
	return Profile{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []asn1.ObjectIdentifier{OIDTimeStamping},
		ExtKeyUsageCritical: true, MaxDays: 5479}
}

// IssuanceError says why an [Authority] refused. It matches
// onecrypto.ErrPolicy.
type IssuanceError struct {
	// Rule names the rule, such as "validity" or "path-length".
	Rule    string
	Message string
}

func (e *IssuanceError) Error() string { return "pkix: issuance refused: " + e.Message }

// Is reports whether target is the policy category.
func (e *IssuanceError) Is(target error) bool { return target == errs.ErrPolicy }

func refuse(rule, message string) error { return &IssuanceError{Rule: rule, Message: message} }

// AuthorityOptions applies to everything an [Authority] issues.
type AuthorityOptions struct {
	// Signature chooses how the CA signs; its Policy also judges the keys
	// certified.
	Signature SignatureOptions
	// SerialOctets is the length of serial numbers, 9 to 20. Default 16.
	SerialOctets int
	// The URLs written into issued certificates.
	OCSPServers, CAIssuers, CRLDistributionPoints []string
}

// Authority is a certification authority: a CA certificate, the signer holding
// its key and the rules of issuance. It does no I/O and reads the clock only for a start
// that is left zero. It does
// not remember what it issued; keep the certificates to be able to revoke them.
type Authority struct {
	certificate *Certificate
	signer      crypto.Signer
	options     AuthorityOptions
}

// String does not show the key, so that printing or logging does not leak it.
func (Authority) String() string { return "pkix.Authority" }

// GoString does the same for %#v.
func (v Authority) GoString() string { return v.String() }

// NewAuthority refuses a certificate that may not issue certificates and a
// signer that does not hold its key. A nil signer serves two-phase use only.
func NewAuthority(ca *Certificate, signer crypto.Signer, opts *AuthorityOptions) (*Authority, error) {
	if ca == nil {
		return nil, malformed("CA certificate (nil)")
	}
	a := &Authority{certificate: ca, signer: signer}
	if opts != nil {
		a.options = *opts
	}
	bc, err := ca.Extensions.BasicConstraints()
	if err != nil {
		return nil, err
	}
	if bc == nil || !bc.CA {
		return nil, refuse("ca-certificate", "the certificate is not a CA certificate (RFC 5280 4.2.1.9)")
	}
	usage, present, err := ca.KeyUsage()
	if err != nil {
		return nil, err
	}
	if present && usage&x509.KeyUsageCertSign == 0 {
		return nil, refuse("ca-key-usage", "the key usage lacks keyCertSign (RFC 5280 4.2.1.3)")
	}
	if signer != nil {
		if _, err := issuerKey(ca, signer); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// Certificate returns the CA certificate.
func (a *Authority) Certificate() *Certificate { return a.certificate }

// IssueRequest is one certificate to issue.
type IssueRequest struct {
	// Request, when set, gives the key, and the subject and alternative names
	// unless Subject or Names replace them, after its signature has been
	// checked. Nothing else in it is used. Its names are the requester's claim:
	// set Subject and Names to what you have checked.
	Request *CertificateRequest
	// PublicKey is used when Request is nil.
	Subject   Name
	PublicKey PublicKeyInfo
	Profile   Profile
	// NotBefore is the start of the validity. Zero means now.
	NotBefore time.Time
	// Days is the validity. Zero means the profile's longest, cut back to the
	// end of the CA certificate.
	Days int
	// Names replaces the names asked for.
	Names []GeneralName
	// PathLen, for a CA profile, asks for a path length.
	PathLen *int
	// Extensions are added. Repeating one the authority writes is refused.
	Extensions Extensions
}

const day = 24 * time.Hour

// startOf is the start of a validity: now when none is given.
func startOf(t time.Time) time.Time {
	if t.IsZero() {
		t = time.Now()
	}
	return t.UTC().Truncate(time.Second)
}

// template applies the rules of issuance.
func (a *Authority) template(r *IssueRequest) (*CertificateTemplate, error) {
	if r == nil {
		return nil, malformed("issue request (nil)")
	}
	p := r.Profile
	subject, key := r.Subject, r.PublicKey
	names := r.Names
	if r.Request != nil {
		if _, err := r.Request.VerifySignature(&VerifyOptions{Policy: a.options.Signature.Policy}); err != nil {
			return nil, &IssuanceError{Rule: "csr-signature", Message: "the request's signature is not good (RFC 2986 3): " + err.Error()}
		}
		if len(subject.RDNs) == 0 {
			subject = r.Request.Subject
		}
		key = r.Request.PublicKey
		if len(names) == 0 && len(p.AllowedNames) > 0 {
			var err error
			if names, err = r.Request.Extensions.SubjectAltNames(); err != nil {
				return nil, err
			}
		}
	}
	pub, err := key.publicKey()
	if err != nil {
		return nil, err
	}
	use := policy.UseSign
	if t := key.KeyType(); t == KeyX25519 || t == KeyX448 || t == KeyRSAOAEP {
		use = policy.UseEncrypt
	}
	if err := a.options.Signature.Policy.CheckKey(pub, use, timeZero).Err(); err != nil {
		return nil, err
	}

	if r.Days < 0 {
		return nil, refuse("validity", "the length of the validity is negative")
	}
	ca := a.certificate
	notBefore := startOf(r.NotBefore)
	// RFC 5280 6.1.3: the issuer must be valid when the certificate starts.
	if notBefore.Before(ca.NotBefore) || notBefore.After(ca.NotAfter) {
		return nil, refuse("issuer-validity", "the CA certificate is not valid at the start of the validity")
	}
	longest := p.maxDays(notBefore)
	if longest <= 0 || longest > 100*366 || r.Days > longest {
		return nil, refuse("validity", "the validity is longer than the profile allows")
	}
	days := r.Days
	if days == 0 {
		days = longest
	}
	// A validity period includes both of its ends (RFC 5280 4.1.2.5).
	notAfter := notBefore.Add(time.Duration(days)*day - time.Second)
	if notAfter.After(ca.NotAfter) {
		if r.Days != 0 {
			return nil, refuse("issuer-validity", "the validity reaches past the CA certificate")
		}
		notAfter = ca.NotAfter
	}

	var extensions Extensions
	add := func(x Extension, err error) error {
		extensions = append(extensions, x)
		return err
	}
	if p.CA {
		pathLen := p.MaxPathLen
		if r.PathLen != nil && (pathLen == nil || *r.PathLen < *pathLen) {
			pathLen = r.PathLen
		}
		bc, err := ca.Extensions.BasicConstraints()
		if err != nil {
			return nil, err
		}
		// RFC 5280 6.1.4 (l), (m).
		if bc != nil && bc.PathLen != nil {
			if *bc.PathLen == 0 {
				return nil, refuse("path-length", "the CA's path length constraint allows no further CA")
			}
			if below := *bc.PathLen - 1; pathLen == nil || below < *pathLen {
				pathLen = &below
			}
		}
		if err := add(BasicConstraints{CA: true, PathLen: pathLen}.Extension()); err != nil {
			return nil, err
		}
	} else {
		if r.PathLen != nil {
			return nil, refuse("path-length", "only a CA certificate takes a path length")
		}
		if err := add(BasicConstraints{}.Extension()); err != nil {
			return nil, err
		}
	}
	usage := p.KeyUsage
	if t := key.KeyType(); t == KeyRSA || t == KeyRSAOAEP {
		usage |= p.RSAKeyUsage
	}
	if usage != 0 {
		if err := add(KeyUsageExtension(usage)); err != nil {
			return nil, err
		}
	}
	if len(p.ExtKeyUsage) > 0 {
		x, err := ExtendedKeyUsageExtension(p.ExtKeyUsage)
		x.Critical = p.ExtKeyUsageCritical
		if err := add(x, err); err != nil {
			return nil, err
		}
	}
	if p.OCSPNoCheck {
		extensions = append(extensions, OCSPNoCheckExtension())
	}
	if p.RequireNames && len(names) == 0 {
		return nil, refuse("names", "the profile requires a subject alternative name")
	}
	if len(names) == 0 && len(subject.RDNs) == 0 {
		return nil, refuse("names", "the certificate would name nobody")
	}
	if len(names) > 0 {
		for _, n := range names {
			if !slices.Contains(p.AllowedNames, n.Kind) {
				return nil, refuse("names", "the profile does not allow a name of this form")
			}
			if !plainName(n) {
				return nil, refuse("names", "a name is empty or holds a space or control character")
			}
		}
		x, err := SubjectAltNameExtension(names)
		// RFC 5280 4.2.1.6.
		x.Critical = len(subject.RDNs) == 0
		if err := add(x, err); err != nil {
			return nil, err
		}
	}
	if err := a.urls(&extensions); err != nil {
		return nil, err
	}
	for _, x := range r.Extensions {
		if _, ok := extensions.Find(x.ID); ok || x.ID.Equal(oidSubjectKeyID) || x.ID.Equal(oidAuthorityKeyID) ||
			x.ID.Equal(oidBasicConstraints) || x.ID.Equal(oidKeyUsage) || x.ID.Equal(oidExtKeyUsage) || x.ID.Equal(oidSubjectAltName) {
			return nil, refuse("extensions", "an added extension is one the authority decides")
		}
		extensions = append(extensions, x)
	}
	if len(extensions.Duplicates()) != 0 {
		return nil, refuse("extensions", "an extension occurs twice")
	}
	octets := a.options.SerialOctets
	if octets == 0 {
		octets = 16
	}
	serial, err := NewSerialNumber(a.options.Signature.Rand, octets)
	if err != nil {
		return nil, err
	}
	return &CertificateTemplate{Subject: subject, PublicKey: key, NotBefore: notBefore, NotAfter: notAfter,
		SerialNumber: serial, Extensions: extensions}, nil
}

// plainName refuses the values that make a name read differently from one
// program to the next.
func plainName(n GeneralName) bool {
	switch n.Kind {
	case DNSName, RFC822Name, URIName:
		for i := range len(n.Text) {
			if n.Text[i] <= ' ' || n.Text[i] >= 0x7f {
				return false
			}
		}
		return n.Text != ""
	case IPAddress:
		return len(n.IP) == 4 || len(n.IP) == 16
	}
	return true
}

func uris(list []string) []GeneralName {
	out := make([]GeneralName, len(list))
	for i, u := range list {
		out[i] = GeneralName{Kind: URIName, Text: u}
	}
	return out
}

func (a *Authority) urls(extensions *Extensions) error {
	var access []AccessDescription
	for _, n := range uris(a.options.OCSPServers) {
		access = append(access, AccessDescription{Method: OIDAccessOCSP, Location: n})
	}
	for _, n := range uris(a.options.CAIssuers) {
		access = append(access, AccessDescription{Method: OIDAccessCAIssuers, Location: n})
	}
	if access != nil {
		x, err := AuthorityInfoAccessExtension(access)
		if err != nil {
			return err
		}
		*extensions = append(*extensions, x)
	}
	if len(a.options.CRLDistributionPoints) > 0 {
		x, err := CRLDistributionPointsExtension([]DistributionPoint{{FullName: uris(a.options.CRLDistributionPoints)}})
		if err != nil {
			return err
		}
		*extensions = append(*extensions, x)
	}
	return nil
}

// Issue signs a certificate. A refusal is an *IssuanceError or matches
// onecrypto.ErrPolicy.
func (a *Authority) Issue(r *IssueRequest) (*Certificate, error) {
	t, err := a.template(r)
	if err != nil {
		return nil, err
	}
	return CreateCertificate(t, a.certificate, a.signer, &a.options.Signature)
}

// PrepareIssue is the first half of [Authority.Issue]; finish with
// [Prepared.CompleteCertificate].
func (a *Authority) PrepareIssue(r *IssueRequest) (*Prepared, error) {
	t, err := a.template(r)
	if err != nil {
		return nil, err
	}
	return prepareCertificate(t, a.certificate, a.certificate.PublicKey, &a.options.Signature)
}

// maySignCRL checks the authority for a revocation list of that date.
func (a *Authority) maySignCRL(t *CRLTemplate) error {
	usage, present, err := a.certificate.KeyUsage()
	if err != nil {
		return err
	}
	if present && usage&x509.KeyUsageCRLSign == 0 {
		return refuse("ca-key-usage", "the key usage lacks cRLSign (RFC 5280 4.2.1.3)")
	}
	// The key is certified for that window only, and thisUpdate is when the
	// list was issued (RFC 5280 5.1.2.4). Set a later thisUpdate to cover an
	// earlier time.
	if t != nil && (t.ThisUpdate.Before(a.certificate.NotBefore) || t.ThisUpdate.After(a.certificate.NotAfter)) {
		return refuse("issuer-validity", "thisUpdate is outside the validity of the CA certificate")
	}
	return nil
}

// CreateCRL signs a complete or delta revocation list.
func (a *Authority) CreateCRL(t *CRLTemplate) (*CRL, error) {
	if err := a.maySignCRL(t); err != nil {
		return nil, err
	}
	return CreateCRL(t, a.certificate, a.signer, &a.options.Signature)
}

// PrepareCRL is the first half of [Authority.CreateCRL]; finish with
// [Prepared.CompleteCRL].
func (a *Authority) PrepareCRL(t *CRLTemplate) (*Prepared, error) {
	if err := a.maySignCRL(t); err != nil {
		return nil, err
	}
	return PrepareCRL(t, a.certificate, &a.options.Signature)
}

// CreateRoot makes a self-signed root certificate under [RootProfile], valid
// for days from notBefore. A zero notBefore means now, zero days ten years.
func CreateRoot(subject Name, signer crypto.Signer, notBefore time.Time, days int, opts *SignatureOptions) (*Certificate, error) {
	key, err := signerKeyInfo(signer)
	if err != nil {
		return nil, err
	}
	p := RootProfile()
	if days == 0 {
		days = rootDays
	}
	if days < 0 || days > p.MaxDays {
		return nil, refuse("validity", "a root is valid for 1 day to 25 years")
	}
	if len(subject.RDNs) == 0 {
		return nil, refuse("names", "a CA needs a subject name (RFC 5280 4.1.2.6)")
	}
	constraints, err := BasicConstraints{CA: true}.Extension()
	if err != nil {
		return nil, err
	}
	usage, err := KeyUsageExtension(p.KeyUsage)
	if err != nil {
		return nil, err
	}
	notBefore = startOf(notBefore)
	return CreateCertificate(&CertificateTemplate{Subject: subject, PublicKey: key, NotBefore: notBefore,
		NotAfter: notBefore.Add(time.Duration(days)*day - time.Second), Extensions: Extensions{constraints, usage}}, nil, signer, opts)
}
