// Package pkix holds lossless models of the PKIX structures: names, public
// keys and certificates (RFC 5280), certification requests (RFC 2986),
// revocation lists, OCSP messages (RFC 6960) and attribute certificates
// (RFC 5755). It builds and signs them, and [Authority] issues certificates and
// revocation lists under profiles.
//
// crypto/x509 refuses some certificates that are valid and occur in practice,
// and cannot represent keys the standard library has no type for.
// [Certificate] keeps the received octets and reads all of them; convert with
// [FromX509] and [Certificate.X509].
//
// Parse functions check structure only. They verify no signature and make no
// trust decision; the VerifySignature methods check one signature and nothing
// else. Path building and validation are not here.
//
// Signing works with any crypto.Signer, in one step or, through [Prepared], in
// two.
package pkix

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	stdpkix "crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/pqkey"
	"recursiveai.org/go/onecrypto/x448"
)

// Parsing limits of this package.
const (
	maxCertificateSize = 1 << 20
	maxExtensions      = 256
	maxNameElements    = 256
)

var parseOptions = der.Options{MaxDepth: 32, MaxElements: 4096}

func malformed(what string) error { return errs.New(errs.ErrFormat, "pkix: malformed "+what) }

// AlgorithmIdentifier is RFC 5280 4.1.1.2.
type AlgorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
	// Parameters is the complete encoding of the parameters element, nil when
	// absent.
	Parameters []byte
}

// Equal reports whether both name the same algorithm with identical
// parameter octets.
func (a AlgorithmIdentifier) Equal(b AlgorithmIdentifier) bool {
	return a.Algorithm.Equal(b.Algorithm) && bytes.Equal(a.Parameters, b.Parameters)
}

// HasNullOrNoParameters reports whether the parameters are absent or NULL,
// the two forms RFC 4055 and RFC 5754 ask readers to treat alike.
func (a AlgorithmIdentifier) HasNullOrNoParameters() bool {
	return a.Parameters == nil || bytes.Equal(derElement(a.Parameters), []byte{5, 0})
}

// ParseAlgorithmIdentifier reads an AlgorithmIdentifier from a parsed
// element.
func ParseAlgorithmIdentifier(e der.Element) (AlgorithmIdentifier, error) {
	var a AlgorithmIdentifier
	if !e.IsUniversal(der.TagSequence) {
		return a, malformed("AlgorithmIdentifier")
	}
	f, err := e.ChildrenMax(2)
	if err != nil || len(f) < 1 {
		return a, malformed("AlgorithmIdentifier")
	}
	if a.Algorithm, err = oidOf(f[0]); err != nil {
		return a, malformed("AlgorithmIdentifier")
	}
	if len(f) == 2 {
		a.Parameters = f[1].Raw
	}
	return a, nil
}

func oidOf(e der.Element) (asn1.ObjectIdentifier, error) {
	if !e.IsUniversal(der.TagOID) {
		return nil, malformed("OBJECT IDENTIFIER")
	}
	return e.OID()
}

// AttributeTypeAndValue is one attribute of a relative distinguished name.
type AttributeTypeAndValue struct {
	Type asn1.ObjectIdentifier
	// Value is the complete encoding of the value element.
	Value []byte
}

// RDN is a relative distinguished name.
type RDN []AttributeTypeAndValue

// Name is a distinguished name. RDNs are in the order of the encoding, which
// is the reverse of the order [Name.String] prints.
type Name struct {
	// Raw is the received encoding. Compare names by these octets.
	Raw  []byte
	RDNs []RDN
}

// ParseName reads an encoded Name.
func ParseName(data []byte) (Name, error) {
	e, err := decode(data, "name")
	if err != nil {
		return Name{}, err
	}
	return nameOf(e)
}

func nameOf(e der.Element) (Name, error) { return ParseOptions{}.withDefaults().name(e) }

func (o ParseOptions) name(e der.Element) (Name, error) {
	n := Name{Raw: e.Raw}
	if len(e.Raw) > o.MaxNameLength {
		return Name{}, errs.New(errs.ErrLimit, "pkix: name too long")
	}
	sets, err := items(e, o.MaxNameElements, "name")
	if err != nil {
		return Name{}, err
	}
	total := 0
	for _, s := range sets {
		if !s.IsUniversal(der.TagSet) {
			return Name{}, malformed("name")
		}
		rdn, err := rdnOf(s, o.MaxNameElements-total)
		if err != nil {
			return Name{}, err
		}
		total += len(rdn)
		n.RDNs = append(n.RDNs, rdn)
	}
	return n, nil
}

// rdnOf reads the content of a relative distinguished name of at most max
// attributes, under whatever tag it carries.
func rdnOf(e der.Element, max int) (RDN, error) {
	var room [2]der.Element
	atvs, err := appendFields(room[:0], e, max, "name")
	if err != nil {
		return nil, err
	}
	if len(atvs) == 0 {
		return nil, malformed("name")
	}
	rdn := make(RDN, 0, len(atvs))
	for _, a := range atvs {
		var room [2]der.Element
		f, err := sequenceIn(room[:0], a, 2, 2, "name")
		if err != nil {
			return nil, err
		}
		oid, err := oidOf(f[0])
		if err != nil {
			return nil, malformed("name")
		}
		rdn = append(rdn, AttributeTypeAndValue{Type: oid, Value: f[1].Raw})
	}
	return rdn, nil
}

var shortNames = map[string]string{
	"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "STREET",
	"2.5.4.10": "O", "2.5.4.11": "OU", "0.9.2342.19200300.100.1.1": "UID",
	"0.9.2342.19200300.100.1.25": "DC",
}

// String returns the name in the form of RFC 4514.
func (n Name) String() string {
	var b strings.Builder
	for i := len(n.RDNs) - 1; i >= 0; i-- {
		if i < len(n.RDNs)-1 {
			b.WriteByte(',')
		}
		for j, a := range n.RDNs[i] {
			if j > 0 {
				b.WriteByte('+')
			}
			short, known := shortNames[a.Type.String()]
			if !known {
				short = a.Type.String()
			}
			b.WriteString(short)
			b.WriteByte('=')
			e, err := parseOptions.Decode(a.Value)
			var text string
			if err == nil {
				text, err = e.Text()
			}
			// RFC 4514 2.4: values of unknown types are written in hex.
			if err != nil || !known {
				b.WriteByte('#')
				b.WriteString(hex.EncodeToString(a.Value))
				continue
			}
			writeEscaped(&b, text)
		}
	}
	return b.String()
}

func writeEscaped(b *strings.Builder, s string) {
	for i, r := range s {
		switch {
		case strings.ContainsRune(`"+,;<>\`, r),
			i == 0 && (r == ' ' || r == '#'),
			i == len(s)-1 && r == ' ':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			b.WriteByte('\\')
			b.WriteString(hex.EncodeToString([]byte{byte(r)}))
		default:
			b.WriteRune(r)
		}
	}
}

// PKIX converts to the crypto/x509/pkix form, which drops what that type
// cannot hold.
func (n Name) PKIX() stdpkix.Name {
	var seq stdpkix.RDNSequence
	for _, r := range n.RDNs {
		var set stdpkix.RelativeDistinguishedNameSET
		for _, a := range r {
			var v any = asn1.RawValue{FullBytes: a.Value}
			if e, err := parseOptions.Decode(a.Value); err == nil {
				if s, err := e.Text(); err == nil {
					v = s
				}
			}
			set = append(set, stdpkix.AttributeTypeAndValue{Type: a.Type, Value: v})
		}
		seq = append(seq, set)
	}
	var out stdpkix.Name
	out.FillFromRDNSequence(&seq)
	return out
}

// PublicKeyInfo is a SubjectPublicKeyInfo (RFC 5280 4.1.2.7).
type PublicKeyInfo struct {
	// Raw is the received encoding.
	Raw       []byte
	Algorithm AlgorithmIdentifier
	// PublicKey is the content of the subjectPublicKey bit string.
	PublicKey []byte
}

// ParsePublicKeyInfo reads an encoded SubjectPublicKeyInfo.
func ParsePublicKeyInfo(data []byte) (PublicKeyInfo, error) {
	e, err := decode(data, "public key")
	if err != nil {
		return PublicKeyInfo{}, err
	}
	return publicKeyOf(e)
}

func publicKeyOf(e der.Element) (PublicKeyInfo, error) {
	p := PublicKeyInfo{Raw: e.Raw}
	bad := func() error { return malformed("public key") }
	f, err := e.ChildrenMax(2)
	if !e.IsUniversal(der.TagSequence) || err != nil || len(f) != 2 || !f[1].IsUniversal(der.TagBitString) {
		return PublicKeyInfo{}, bad()
	}
	if p.Algorithm, err = ParseAlgorithmIdentifier(f[0]); err != nil {
		return PublicKeyInfo{}, err
	}
	bits, unused, err := f[1].BitString()
	if err != nil || unused != 0 {
		return PublicKeyInfo{}, bad()
	}
	p.PublicKey = bits
	return p, nil
}

// Key returns the key as *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey,
// *ecdh.PublicKey (X25519), or for the keys the standard library has no type
// for, ed448.PublicKey, *x448.PublicKey, *brainpool.PublicKey or the public key
// type of the post-quantum packages.
//
// Other keys return an error matching onecrypto.ErrUnsupported, as do
// encodings the standard library rejects, such as points that are not on their
// curve. A malformed Ed448, X448 or Brainpool key matches
// onecrypto.ErrFormat, as does an RSA key that is not the DER of its modulus
// and exponent alone. As with Ed25519, an Ed448 key is checked for length
// only here; verification refuses one that is not a point.
func (p PublicKeyInfo) Key() (crypto.PublicKey, error) {
	if k, ok, err := p.ownKey(); ok {
		return k, err
	}
	// crypto/x509 reads DER only; a key in BER is rewritten for it.
	k, err := x509.ParsePKIXPublicKey(p.der())
	if err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "pkix: public key not usable", err)
	}
	if _, ok := k.(*rsa.PublicKey); ok {
		// crypto/x509 accepts more than the DER of the two integers.
		if _, err := rsaPublicKey(p.PublicKey); err != nil {
			return nil, err
		}
	}
	return k, nil
}

var (
	oidX448        = asn1.ObjectIdentifier{1, 3, 101, 111}
	oidEd448       = asn1.ObjectIdentifier{1, 3, 101, 113}
	oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
)

// brainpoolCurves has each identifier once: Curve.OID returns a copy.
var brainpoolCurves = func() (out [3]struct {
	curve *brainpool.Curve
	oid   asn1.ObjectIdentifier
}) {
	for i, c := range []*brainpool.Curve{brainpool.P256r1(), brainpool.P384r1(), brainpool.P512r1()} {
		out[i].curve, out[i].oid = c, c.OID()
	}
	return out
}()

// ownKey reads the keys the standard library has no type for. ok is false for
// every other key.
func (p PublicKeyInfo) ownKey() (key crypto.PublicKey, ok bool, err error) {
	if a := pqkey.ByOID(p.Algorithm.Algorithm); a != nil {
		if p.Algorithm.Parameters != nil {
			return nil, true, malformed("public key: parameters")
		}
		k, err := a.Public(p.PublicKey)
		return k, true, err
	}
	switch a := p.Algorithm; {
	case a.Algorithm.Equal(oidEd448), a.Algorithm.Equal(oidX448):
		// RFC 8410 section 3: the parameters are absent.
		if a.Parameters != nil {
			return nil, true, malformed("public key: parameters")
		}
		if a.Algorithm.Equal(oidX448) {
			k, err := x448.NewPublicKey(p.PublicKey)
			if err != nil {
				return nil, true, err
			}
			return k, true, nil
		}
		if len(p.PublicKey) != ed448.PublicKeySize {
			return nil, true, malformed("Ed448 public key")
		}
		return ed448.PublicKey(bytes.Clone(p.PublicKey)), true, nil
	case a.Algorithm.Equal(oidECPublicKey):
		// RFC 5480 2.1.1: the curve is named.
		e, err := parseOptions.Decode(a.Parameters)
		if err != nil {
			return nil, false, nil
		}
		id, err := oidOf(e)
		if err != nil {
			return nil, false, nil
		}
		for _, b := range brainpoolCurves {
			if id.Equal(b.oid) {
				c := b.curve
				k, err := brainpool.NewPublicKey(c, p.PublicKey)
				if err != nil {
					return nil, true, err
				}
				return k, true, nil
			}
		}
	}
	return nil, false, nil
}

// der returns the distinguished encoding of the key info, which is Raw itself
// for all but keys that were read in BER.
func (p PublicKeyInfo) der() []byte {
	if isDER(p.Raw) {
		return p.Raw
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.OID(p.Algorithm.Algorithm)
			if p.Algorithm.Parameters != nil {
				b.Raw(derElement(p.Algorithm.Parameters))
			}
		})
		b.BitString(p.PublicKey)
	})
	raw, err := b.Bytes()
	if err != nil {
		return p.Raw
	}
	return raw
}

// Extension is a certificate extension (RFC 5280 4.2).
type Extension struct {
	ID       asn1.ObjectIdentifier
	Critical bool
	// Value is the content of the extnValue octet string.
	Value []byte
}

// Certificate is an X.509 certificate (RFC 5280 4.1) as received.
type Certificate struct {
	// Raw is the whole certificate and RawTBS the signed part, both as
	// received.
	Raw, RawTBS        []byte
	Version            int
	SerialNumber       *big.Int
	SignatureAlgorithm AlgorithmIdentifier
	Issuer, Subject    Name
	NotBefore          time.Time
	NotAfter           time.Time
	PublicKey          PublicKeyInfo
	Extensions         Extensions
	Signature          []byte
	// IssuerUniqueID and SubjectUniqueID are nil when absent (RFC 5280
	// 4.1.2.8).
	IssuerUniqueID, SubjectUniqueID *asn1.BitString
}

// Extension returns the extension with the given identifier.
func (c *Certificate) Extension(id asn1.ObjectIdentifier) (Extension, bool) {
	return c.Extensions.Find(id)
}

// SubjectKeyID returns the subject key identifier extension, if there is one
// that can be read.
func (c *Certificate) SubjectKeyID() ([]byte, bool) {
	id, err := c.Extensions.SubjectKeyID()
	return id, err == nil && id != nil
}

// KeyUsage returns the key usage extension. present is false when the
// certificate has none, in which case no use is excluded.
func (c *Certificate) KeyUsage() (usage x509.KeyUsage, present bool, err error) {
	return c.Extensions.KeyUsage()
}

// SelfIssued reports whether the issuer and subject names match (RFC 5280 6.1).
func (c *Certificate) SelfIssued() bool { return c.Issuer.Match(c.Subject) }

// SelfSigned reports whether the certificate is self-issued and its signature
// verifies under its own key. Weak algorithms do not change the answer. It says
// nothing about trust.
func (c *Certificate) SelfSigned() bool {
	if !c.SelfIssued() {
		return false
	}
	s, err := schemeOf(c.SignatureAlgorithm)
	if err != nil {
		return false
	}
	key, err := c.PublicKey.signingKey(s)
	// The policy is asked only to bound the size of the key.
	if err != nil {
		return false
	}
	if k, ok := key.(*rsa.PublicKey); ok && k.N.BitLen() > 16384 {
		return false
	}
	ok, err := s.check(key, c.RawTBS, c.Signature)
	return err == nil && ok
}

// IsDER reports whether the certificate is in the distinguished encoding.
func (c *Certificate) IsDER() bool {
	return isDER(c.Raw)
}

// PEM returns the certificate as a PEM block.
func (c *Certificate) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// X509 parses the certificate with crypto/x509. It fails, matching
// onecrypto.ErrUnsupported, for certificates that package rejects.
func (c *Certificate) X509() (*x509.Certificate, error) {
	x, err := x509.ParseCertificate(c.Raw)
	if err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "pkix: crypto/x509 rejects the certificate", err)
	}
	return x, nil
}

// FromX509 returns the lossless model of a parsed certificate.
func FromX509(c *x509.Certificate) (*Certificate, error) {
	if c == nil {
		return nil, malformed("certificate (nil)")
	}
	return ParseCertificate(c.Raw, nil)
}

// ParseCertificate reads one certificate. BER length
// forms are accepted, since the signature is checked over the received octets;
// nothing may follow the certificate. A repeated extension is refused. The
// result aliases a copy of data.
// A nil opts means the default limits.
func ParseCertificate(data []byte, opts *ParseOptions) (*Certificate, error) {
	return optionsOf(opts).parseCertificate(data)
}

func (o ParseOptions) parseCertificate(data []byte) (*Certificate, error) {
	const what = "certificate"
	o = o.withDefaults()
	e, err := decodeCopy(data, o.MaxSize, what)
	if err != nil {
		return nil, err
	}
	tbs, alg, sig, err := signed(e, what)
	if err != nil {
		return nil, err
	}
	c := &Certificate{Raw: e.Raw, RawTBS: tbs.Raw, Version: 1, SignatureAlgorithm: alg, Signature: sig}
	var room [10]der.Element
	f, err := sequenceIn(room[:0], tbs, 6, 10, what)
	if err != nil {
		return nil, err
	}
	bad := func() error { return malformed(what) }
	if f[0].IsContext(0) {
		v, err := f[0].Explicit()
		if err != nil || !v.IsUniversal(der.TagInteger) {
			return nil, bad()
		}
		n, err := v.Int64()
		if err != nil || n < 0 || n > 2 {
			return nil, bad()
		}
		c.Version, f = int(n)+1, f[1:]
	}
	if len(f) < 6 || !f[0].IsUniversal(der.TagInteger) {
		return nil, bad()
	}
	if c.SerialNumber, err = f[0].BigInt(); err != nil {
		return nil, derError(what, err)
	}
	// RFC 5280 4.1.1.2: the signed copy of the algorithm must match the outer
	// one, or the outer one is not covered by the signature.
	inner, err := ParseAlgorithmIdentifier(f[1])
	if err != nil || !inner.Equal(c.SignatureAlgorithm) {
		return nil, bad()
	}
	if c.Issuer, err = o.name(f[2]); err != nil {
		return nil, err
	}
	validity, err := sequence(f[3], 2, 2, what)
	if err != nil {
		return nil, err
	}
	if c.NotBefore, err = validity[0].Time(); err != nil {
		return nil, bad()
	}
	if c.NotAfter, err = validity[1].Time(); err != nil {
		return nil, bad()
	}
	if c.Subject, err = o.name(f[4]); err != nil {
		return nil, err
	}
	if c.PublicKey, err = publicKeyOf(f[5]); err != nil {
		return nil, err
	}
	// issuerUniqueID [1], subjectUniqueID [2], extensions [3].
	last := uint32(0)
	for _, x := range f[6:] {
		if x.Class != der.ClassContext || x.Tag <= last || x.Tag > 3 {
			return nil, bad()
		}
		last = x.Tag
		if x.Tag == 3 {
			if c.Extensions, err = o.wrappedExtensions(x); err != nil {
				return nil, err
			}
			continue
		}
		bits, unused, err := x.BitString()
		if err != nil {
			return nil, bad()
		}
		id := &asn1.BitString{Bytes: bits, BitLength: 8*len(bits) - unused}
		if x.Tag == 1 {
			c.IssuerUniqueID = id
		} else {
			c.SubjectUniqueID = id
		}
	}
	return c, nil
}

// wrappedExtensions reads an explicitly tagged Extensions field.
func (o ParseOptions) wrappedExtensions(wrapper der.Element) (Extensions, error) {
	seq, err := wrapper.Explicit()
	if err != nil {
		return nil, derError("extensions", err)
	}
	return o.extensions(seq)
}

func (o ParseOptions) extensions(seq der.Element) (Extensions, error) {
	const what = "extensions"
	list, err := items(seq, o.MaxExtensions, what)
	if err != nil {
		return nil, err
	}
	out := make(Extensions, 0, len(list))
	var seen map[string]bool
	if len(list) > 32 {
		seen = make(map[string]bool, len(list))
	}
	for _, item := range list {
		var room [3]der.Element
		f, err := sequenceIn(room[:0], item, 2, 3, what)
		if err != nil {
			return nil, err
		}
		bad := func() error { return malformed(what) }
		var x Extension
		if x.ID, err = oidOf(f[0]); err != nil {
			return nil, bad()
		}
		// RFC 5280 4.2: at most one instance of an extension.
		if !o.KeepDuplicateExtensions {
			var again bool
			if seen == nil {
				again = slices.ContainsFunc(out, func(y Extension) bool { return y.ID.Equal(x.ID) })
			} else {
				key := x.ID.String()
				again, seen[key] = seen[key], true
			}
			if again {
				return nil, malformed("extensions: " + x.ID.String() + " occurs twice")
			}
		}
		if len(f) == 3 {
			if !f[1].IsUniversal(der.TagBoolean) {
				return nil, bad()
			}
			if x.Critical, err = f[1].Bool(); err != nil {
				return nil, bad()
			}
		}
		if x.Value, err = octetsOf(f[len(f)-1], what); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, nil
}
