package inventory

import (
	"bytes"
	"crypto"
	"crypto/mlkem"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"slices"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/internal/pemutil"
	ourmlkem "recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

const (
	keySuffix = ".key"
	// sameSuffix stands for the input's own extension.
	sameSuffix = "*"
)

// newKey generates the replacement for a signing or a decryption key, and
// returns it with its public half.
func (f *fixer) newKey(encrypts bool) (crypto.PrivateKey, crypto.PublicKey, error) {
	p := f.policy.Clone()
	if f.q.Target != "" {
		t := targets[f.q.Target]
		if t.encrypts != encrypts {
			return nil, nil, refuse(UnsupportedTarget, string(f.q.Target)+" does not serve what the old key is for")
		}
		p.NewSignature, p.NewKEM = t.alg, t.alg
	}
	var key crypto.PrivateKey
	var err error
	if encrypts {
		key, err = p.NewDecryptionKey()
	} else {
		key, err = p.NewSigningKey()
	}
	if err != nil {
		return nil, nil, &FixError{UnsupportedTarget, err}
	}
	var public crypto.PublicKey
	switch k := key.(type) {
	case *mlkem.DecapsulationKey768:
		public = k.EncapsulationKey()
	case *mlkem.DecapsulationKey1024:
		public = k.EncapsulationKey()
	case *ourmlkem.DecapsulationKey:
		public = k.EncapsulationKey()
	case interface{ Public() crypto.PublicKey }:
		public = k.Public()
	}
	name := p.NewSignature
	if encrypts {
		name = p.NewKEM
	}
	f.say("new " + string(name) + " key")
	return key, public, nil
}

var (
	oidSubjectKeyID   = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidKeyUsage       = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidAuthorityKeyID = asn1.ObjectIdentifier{2, 5, 29, 35}
)

// renewed are the extensions that belong to the old key or the old issuer
// (RFC 5280 4.2; RFC 6962 3.3).
var renewed = []asn1.ObjectIdentifier{
	oidSubjectKeyID, oidAuthorityKeyID,
	{2, 5, 29, 31}, {2, 5, 29, 46}, // CRL distribution points, freshest CRL
	{1, 3, 6, 1, 5, 5, 7, 1, 1},                                            // authority information access
	{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, {1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, // certificate transparency
}

// delegable are the extensions of an old certificate that a CA may be asked
// to sign again: they describe the subject or restrict what it can do. Any
// other one could mean something to a relying party that the CA's owner never
// saw, such as a permission in a private arc or a mapping between policies.
var delegable = []asn1.ObjectIdentifier{
	{2, 5, 29, 17}, // subject alternative name
	oidKeyUsage,
	{2, 5, 29, 19},                // basic constraints
	{2, 5, 29, 30},                // name constraints
	{2, 5, 29, 32},                // certificate policies
	{2, 5, 29, 36},                // policy constraints
	{2, 5, 29, 37},                // extended key usage
	{2, 5, 29, 54},                // inhibit anyPolicy
	{1, 3, 6, 1, 5, 5, 7, 1, 24},  // TLS features (RFC 7633)
	{1, 2, 840, 113549, 1, 9, 15}, // S/MIME capabilities (RFC 4262)
}

// carried returns the extensions of the old certificate or request that go
// into the new one, with the key usage fitted to the new key. With byCA, a CA
// signs the result, and only the delegable ones pass.
func (f *fixer) carried(old pkix.Extensions, encrypts, byCA bool) (pkix.Extensions, error) {
	var out pkix.Extensions
	for _, x := range old {
		switch {
		case slices.ContainsFunc(renewed, x.ID.Equal):
			if !x.ID.Equal(oidSubjectKeyID) && !x.ID.Equal(oidAuthorityKeyID) {
				f.say("left out extension " + x.ID.String() + ", which the issuer writes")
			}
			continue
		case byCA && !slices.ContainsFunc(delegable, x.ID.Equal):
			// Without a critical extension the certificate would mean
			// something else (RFC 5280 4.2).
			if x.Critical {
				return nil, refuse(UnsupportedInput, "the critical extension "+x.ID.String()+" is not one a CA takes over")
			}
			f.say("left out extension " + x.ID.String() + ", which a CA does not take over")
			continue
		case x.ID.Equal(oidKeyUsage):
			usage, _, err := old.KeyUsage()
			if err != nil {
				return nil, &FixError{UnsupportedInput, err}
			}
			if encrypts {
				// RFC 9935 5: a KEM key may only encipher keys.
				usage = x509.KeyUsageKeyEncipherment
			} else if usage &= x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment |
				x509.KeyUsageCertSign | x509.KeyUsageCRLSign; usage == 0 {
				usage = x509.KeyUsageDigitalSignature
			}
			if x, err = pkix.KeyUsageExtension(usage); err != nil {
				return nil, failed(UnsupportedInput, err)
			}
		}
		out = append(out, x)
		f.say("carried extension " + x.ID.String())
	}
	return out, nil
}

// powerful reports whether old lets its holder speak for others: issue
// certificates or revocation lists, answer for revocation, stamp time, or
// serve any purpose at all.
func powerful(old *pkix.Certificate) (bool, error) {
	bc, err := old.Extensions.BasicConstraints()
	if err != nil {
		return false, &FixError{UnsupportedInput, err}
	}
	usage, _, err := old.KeyUsage()
	if err != nil {
		return false, &FixError{UnsupportedInput, err}
	}
	purposes, err := old.Extensions.ExtendedKeyUsage()
	if err != nil {
		return false, &FixError{UnsupportedInput, err}
	}
	for _, p := range purposes {
		// RFC 5280 4.2.1.12: anyExtendedKeyUsage, timeStamping, OCSPSigning.
		if slices.ContainsFunc([]asn1.ObjectIdentifier{{2, 5, 29, 37, 0}, {1, 3, 6, 1, 5, 5, 7, 3, 8},
			{1, 3, 6, 1, 5, 5, 7, 3, 9}}, p.Equal) {
			return true, nil
		}
	}
	return bc != nil && bc.CA || usage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0, nil
}

// vouched checks that the certificate old, whose names and powers ca is about
// to sign, comes from ca or from someone the caller named. A file's own say-so
// is not enough: anyone can write a certificate. Without required, a
// certificate of unknown origin passes and the report says so.
func (f *fixer) vouched(ca, old *pkix.Certificate, required bool) error {
	vouchers, err := f.vouchers(ca)
	if err != nil {
		return err
	}
	if f.vouchedFor(old, vouchers) {
		return nil
	}
	if !required {
		f.say("neither this CA nor a named issuer issued the old certificate: check the names the new one carries, those of " + strconv.Quote(old.Subject.String()))
		return nil
	}
	if f.q.Force == "" {
		return refuse(InvalidOriginal, "a certificate that neither this CA nor a named issuer issued is reissued only when forced")
	}
	f.say("forced: " + f.q.Force)
	return nil
}

// vouchers are the certificates the caller vouches with: those of
// VerifyCertificates and the CA, when there is one.
func (f *fixer) vouchers(ca *pkix.Certificate) ([]*pkix.Certificate, error) {
	var out []*pkix.Certificate
	if ca != nil {
		out = append(out, ca)
	}
	for _, name := range f.q.VerifyCertificates {
		data, err := f.read(name)
		if err != nil {
			return nil, err
		}
		for _, raw := range certificatesIn(data) {
			if c, err := pkix.ParseCertificate(raw, nil); err == nil {
				out = append(out, c)
			}
		}
	}
	return out, nil
}

// vouchedFor reports whether c is one of the vouchers, or was issued by one of
// them that is a CA. A named certificate of anyone else says nothing about the
// names its key may put in certificates.
func (f *fixer) vouchedFor(c *pkix.Certificate, vouchers []*pkix.Certificate) bool {
	return isNamed(c, vouchers) || f.issuedBy(c, vouchers)
}

func isNamed(c *pkix.Certificate, vouchers []*pkix.Certificate) bool {
	return slices.ContainsFunc(vouchers, func(v *pkix.Certificate) bool { return bytes.Equal(v.Raw, c.Raw) })
}

// The purposes under which a CA lets a key sign documents (RFC 5280 4.2.1.12,
// RFC 9336 3.2).
var signingPurposes = []asn1.ObjectIdentifier{
	{2, 5, 29, 37, 0},            // anyExtendedKeyUsage
	{1, 3, 6, 1, 5, 5, 7, 3, 4},  // emailProtection
	{1, 3, 6, 1, 5, 5, 7, 3, 36}, // documentSigning
}

// signerUnfit says why the holder of c is not someone whose content the caller
// signs again, or returns "" when it is. A certificate the caller named is
// taken as it is. One that only chains to a CA the caller named must also be
// for signing: that CA may have certified servers and devices, whose holders
// the caller never meant to speak for.
func (f *fixer) signerUnfit(c *pkix.Certificate, vouchers []*pkix.Certificate) string {
	if isNamed(c, vouchers) {
		return ""
	}
	if !f.issuedBy(c, vouchers) {
		return "nobody vouches for it"
	}
	usage, present, err := c.KeyUsage()
	if err != nil || present && usage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		return "the key usage of its certificate does not allow signing"
	}
	purposes, err := c.Extensions.ExtendedKeyUsage()
	if err != nil || len(purposes) > 0 && !slices.ContainsFunc(purposes, func(p asn1.ObjectIdentifier) bool {
		return slices.ContainsFunc(signingPurposes, p.Equal)
	}) {
		return "its certificate is issued for other purposes than signing documents"
	}
	return ""
}

// sayValidity reports a signer's certificate that is not valid at the time of
// the fix. An expired one is the usual reason to sign again, so it is no
// ground to refuse.
func (f *fixer) sayValidity(c *pkix.Certificate) {
	switch {
	case f.q.Time.After(c.NotAfter):
		f.say("the certificate of this signer expired on " + c.NotAfter.UTC().Format(time.DateOnly))
	case f.q.Time.Before(c.NotBefore):
		f.say("the certificate of this signer is not valid before " + c.NotBefore.UTC().Format(time.DateOnly))
	}
}

func (f *fixer) issuedBy(c *pkix.Certificate, vouchers []*pkix.Certificate) bool {
	// Where c came from is a fact about it, not a question of which
	// algorithms the caller accepts for new data: Standard judges it, as of
	// when it was issued, since an expired certificate is the usual thing to
	// replace. Only the FIPS restriction is the caller's.
	origin := policy.Standard()
	origin.FIPS = f.policy.FIPS
	for _, v := range vouchers {
		usage, present, usageErr := v.KeyUsage()
		if bc, err := v.Extensions.BasicConstraints(); err != nil || bc == nil || !bc.CA ||
			usageErr != nil || present && usage&x509.KeyUsageCertSign == 0 {
			continue
		}
		if _, err := c.VerifySignature(v.PublicKey, &pkix.VerifyOptions{Policy: origin, Time: c.NotBefore}); err == nil {
			return true
		}
	}
	return false
}

// maxIssuers bounds the certificates tried from one file.
const maxIssuers = 64

// certificatesIn returns the CERTIFICATE blocks of a PEM file, or data itself
// when it is binary or holds no PEM.
func certificatesIn(data []byte) [][]byte {
	var out [][]byte
	blocks := false
	for rest := pemutil.Text(data); len(out) < maxIssuers; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		blocks = true
		if b.Type == "CERTIFICATE" {
			out = append(out, b.Bytes)
		}
	}
	if !blocks {
		return [][]byte{data}
	}
	return out
}

func (f *fixer) signatureOptions() *pkix.SignatureOptions {
	return &pkix.SignatureOptions{Policy: f.policy}
}

// loadCA reads the certificate and key of the CA the request names.
func (f *fixer) loadCA() (*pkix.Certificate, crypto.Signer, error) {
	if f.q.CACertificate == "" || f.q.CAKey == "" {
		return nil, nil, refuse(MissingInput, "a CA takes both its certificate and its key")
	}
	data, err := f.read(f.q.CACertificate)
	if err != nil {
		return nil, nil, err
	}
	ca, err := pkix.ParseCertificate(derOf(data, "CERTIFICATE"), nil)
	if err != nil {
		return nil, nil, &FixError{UnsupportedInput, err}
	}
	key, _, err := f.signer(f.q.CAKey)
	if err != nil {
		return nil, nil, err
	}
	if !samePublic(ca.PublicKey, key.Public()) {
		return nil, nil, refuse(WrongKey, "the CA key is not that of the CA certificate")
	}
	usage, present, usageErr := ca.KeyUsage()
	if bc, err := ca.Extensions.BasicConstraints(); err != nil || bc == nil || !bc.CA ||
		usageErr != nil || present && usage&x509.KeyUsageCertSign == 0 {
		return nil, nil, refuse(UnsupportedInput, "the CA certificate is not that of a CA")
	}
	return ca, key, nil
}

func samePublic(info pkix.PublicKeyInfo, pub crypto.PublicKey) bool {
	other, err := pkix.NewPublicKeyInfo(pub)
	return err == nil && bytes.Equal(other.PublicKey, info.PublicKey)
}

func (f *fixer) reissue(data []byte) error {
	f.locked = hasProtectedKey(data)
	if f.q.ACME != nil {
		return f.reissueACME(data)
	}
	if b, _ := pemutil.Decode(data); b != nil {
		switch b.Type {
		case "CERTIFICATE":
			return f.reissueCertificate(b.Bytes)
		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			return f.reissueRequest(b.Bytes)
		}
		return f.reissueKey(data)
	}
	if _, err := pkix.ParseCertificate(data, nil); err == nil {
		return f.reissueCertificate(data)
	}
	if _, err := pkix.ParseRequest(data, nil); err == nil {
		return f.reissueRequest(data)
	}
	return f.reissueKey(data)
}

func (f *fixer) reissueKey(data []byte) error {
	old, protected, err := f.privateKey(data)
	if err != nil {
		return err
	}
	encrypts := f.q.Target != "" && targets[f.q.Target].encrypts
	if s, ok := old.(crypto.Signer); !ok {
		encrypts = true
	} else if _, rsa := s.Public().(interface{ Size() int }); !rsa && encrypts {
		return refuse(UnsupportedTarget, "a signing key cannot become a decryption key")
	}
	key, _, err := f.newKey(encrypts)
	if err != nil {
		return err
	}
	return f.addKey(sameSuffix, key, protected)
}

func (f *fixer) reissueRequest(data []byte) error {
	old, err := pkix.ParseRequest(data, nil)
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	extensions, err := f.carried(old.Extensions, false, false)
	if err != nil {
		return err
	}
	key, _, err := f.newKey(false)
	if err != nil {
		return err
	}
	return f.request(old.Subject, extensions, key)
}

// request writes a PKCS #10 request (RFC 2986) and its key.
func (f *fixer) request(subject pkix.Name, extensions pkix.Extensions, key crypto.PrivateKey) error {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return refuse(UnsupportedTarget, "the new key cannot sign a request")
	}
	r, err := pkix.CreateRequest(&pkix.RequestTemplate{Subject: subject, Extensions: extensions}, signer, f.signatureOptions())
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	f.add(sameSuffix, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: r.Raw}), false)
	return f.addReplacement(keySuffix, key)
}

func (f *fixer) reissueCertificate(data []byte) error {
	old, err := pkix.ParseCertificate(data, nil)
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	encrypts := usageOfCertificate(old) == Encryption
	var ca *pkix.Certificate
	var caKey crypto.Signer
	if f.q.CACertificate != "" || f.q.CAKey != "" {
		if ca, caKey, err = f.loadCA(); err != nil {
			return err
		}
		// One file the caller picked may move to a new CA. A certificate
		// that carries power over others, or that a list merely turned up,
		// has to show where it came from.
		power, err := powerful(old)
		if err != nil {
			return err
		}
		if err := f.vouched(ca, old, power || f.q.listed); err != nil {
			return err
		}
	}
	extensions, err := f.carried(old.Extensions, encrypts, ca != nil)
	if err != nil {
		return err
	}
	bc, err := old.Extensions.BasicConstraints()
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	if bc != nil && bc.CA {
		f.say("the new certificate is a CA certificate")
	}
	key, public, err := f.newKey(encrypts)
	if err != nil {
		return err
	}
	// Without a CA, only a certificate that signed itself can be made again.
	if ca == nil && !old.SelfSigned() {
		if encrypts {
			f.say("no request is written: a KEM key cannot sign one, so enrol its public key with a protocol that proves possession another way")
			return f.addReplacement(keySuffix, key)
		}
		return f.request(old.Subject, extensions, key)
	}
	info, err := pkix.NewPublicKeyInfo(public)
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	lifetime := old.NotAfter.Sub(old.NotBefore)
	t := &pkix.CertificateTemplate{Subject: old.Subject, PublicKey: info, NotBefore: f.q.Time,
		NotAfter: f.q.Time.Add(lifetime), Extensions: extensions}
	if ca != nil && t.NotAfter.After(ca.NotAfter) {
		t.NotAfter = ca.NotAfter
		f.say("the validity is shortened to end with the CA certificate")
	}
	signer := caKey
	if ca == nil {
		s, ok := key.(crypto.Signer)
		if !ok {
			return refuse(UnsupportedTarget, "the new key cannot sign its own certificate")
		}
		signer = s
		f.say("the new certificate is self-signed: whoever relies on it has to trust it directly")
	}
	c, err := pkix.CreateCertificate(t, ca, signer, f.signatureOptions())
	if err != nil {
		if errors.Is(err, onecrypto.ErrPolicy) {
			return &FixError{UnsupportedInput, err}
		}
		return failed(UnsupportedTarget, err)
	}
	f.say("the old certificate stays valid until it expires or is revoked")
	f.add(sameSuffix, c.PEM(), false)
	return f.addReplacement(keySuffix, key)
}
