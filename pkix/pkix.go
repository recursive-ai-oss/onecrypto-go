// Package pkix holds lossless models of the PKIX structures (RFC 5280):
// names, algorithm identifiers, public keys and certificates.
//
// crypto/x509 refuses some certificates that are valid and occur in practice,
// and cannot represent keys the standard library has no type for.
// [Certificate] keeps the received octets and reads all of them; convert with
// [FromX509] and [Certificate.X509].
//
// Parse functions check structure only. They verify no signature and make no
// trust decision.
package pkix

import (
	"bytes"
	"crypto"
	"crypto/x509"
	stdpkix "crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"slices"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/x448"
)

// Parsing limits of this package.
const (
	maxCertificateSize = 1 << 20
	maxExtensions      = 256
	maxNameElements    = 256
)

var (
	oidSubjectKeyID = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidKeyUsage     = asn1.ObjectIdentifier{2, 5, 29, 15}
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
	return a.Parameters == nil || bytes.Equal(a.Parameters, []byte{5, 0})
}

// ParseAlgorithmIdentifier reads an AlgorithmIdentifier from a parsed
// element.
func ParseAlgorithmIdentifier(e der.Element) (AlgorithmIdentifier, error) {
	var a AlgorithmIdentifier
	if !e.IsUniversal(der.TagSequence) {
		return a, malformed("AlgorithmIdentifier")
	}
	f, err := e.Children()
	if err != nil || len(f) < 1 || len(f) > 2 {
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
	e, err := parseOptions.Decode(data)
	if err != nil {
		return Name{}, errs.Wrap(errs.ErrFormat, "pkix: malformed name", err)
	}
	return nameOf(e)
}

func nameOf(e der.Element) (Name, error) {
	n := Name{Raw: e.Raw}
	bad := malformed("name")
	if !e.IsUniversal(der.TagSequence) {
		return Name{}, bad
	}
	sets, err := e.Children()
	if err != nil || len(sets) > maxNameElements {
		return Name{}, bad
	}
	total := 0
	for _, s := range sets {
		if !s.IsUniversal(der.TagSet) {
			return Name{}, bad
		}
		atvs, err := s.Children()
		if total += len(atvs); err != nil || len(atvs) == 0 || total > maxNameElements {
			return Name{}, bad
		}
		rdn := make(RDN, 0, len(atvs))
		for _, a := range atvs {
			f, err := a.Children()
			if !a.IsUniversal(der.TagSequence) || err != nil || len(f) != 2 {
				return Name{}, bad
			}
			oid, err := oidOf(f[0])
			if err != nil {
				return Name{}, bad
			}
			rdn = append(rdn, AttributeTypeAndValue{Type: oid, Value: f[1].Raw})
		}
		n.RDNs = append(n.RDNs, rdn)
	}
	return n, nil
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
	e, err := parseOptions.Decode(data)
	if err != nil {
		return PublicKeyInfo{}, errs.Wrap(errs.ErrFormat, "pkix: malformed public key", err)
	}
	return publicKeyOf(e)
}

func publicKeyOf(e der.Element) (PublicKeyInfo, error) {
	p := PublicKeyInfo{Raw: e.Raw}
	bad := malformed("public key")
	f, err := e.Children()
	if !e.IsUniversal(der.TagSequence) || err != nil || len(f) != 2 || !f[1].IsUniversal(der.TagBitString) {
		return PublicKeyInfo{}, bad
	}
	if p.Algorithm, err = ParseAlgorithmIdentifier(f[0]); err != nil {
		return PublicKeyInfo{}, err
	}
	bits, unused, err := f[1].BitString()
	if err != nil || unused != 0 {
		return PublicKeyInfo{}, bad
	}
	p.PublicKey = bits
	return p, nil
}

// Key returns the key as *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey,
// *ecdh.PublicKey (X25519), or for the keys the standard library has no type
// for, ed448.PublicKey, *x448.PublicKey or *brainpool.PublicKey.
//
// Other keys return an error matching onecrypto.ErrUnsupported, as do
// encodings the standard library rejects, such as points that are not on their
// curve. A malformed Ed448, X448 or Brainpool key matches
// onecrypto.ErrFormat. As with Ed25519, an Ed448 key is checked for length
// only here; verification refuses one that is not a point.
func (p PublicKeyInfo) Key() (crypto.PublicKey, error) {
	if k, ok, err := p.ownKey(); ok {
		return k, err
	}
	k, err := x509.ParsePKIXPublicKey(p.Raw)
	if err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "pkix: public key not usable", err)
	}
	return k, nil
}

var (
	oidX448        = asn1.ObjectIdentifier{1, 3, 101, 111}
	oidEd448       = asn1.ObjectIdentifier{1, 3, 101, 113}
	oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
)

// ownKey reads the keys the standard library has no type for. ok is false for
// every other key.
func (p PublicKeyInfo) ownKey() (key crypto.PublicKey, ok bool, err error) {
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
		for _, c := range []*brainpool.Curve{brainpool.P256r1(), brainpool.P384r1(), brainpool.P512r1()} {
			if id.Equal(c.OID()) {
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
	Extensions         []Extension
	Signature          []byte
}

// Extension returns the extension with the given identifier.
func (c *Certificate) Extension(id asn1.ObjectIdentifier) (Extension, bool) {
	for _, x := range c.Extensions {
		if x.ID.Equal(id) {
			return x, true
		}
	}
	return Extension{}, false
}

// SubjectKeyID returns the subject key identifier extension, if there is one
// that can be read.
func (c *Certificate) SubjectKeyID() ([]byte, bool) {
	x, ok := c.Extension(oidSubjectKeyID)
	if !ok {
		return nil, false
	}
	e, err := parseOptions.Decode(x.Value)
	if err != nil || !e.IsUniversal(der.TagOctetString) || e.Constructed {
		return nil, false
	}
	return e.Content, true
}

// KeyUsage returns the key usage extension. present is false when the
// certificate has none, in which case no use is excluded.
func (c *Certificate) KeyUsage() (usage x509.KeyUsage, present bool, err error) {
	x, ok := c.Extension(oidKeyUsage)
	if !ok {
		return 0, false, nil
	}
	e, err := parseOptions.Decode(x.Value)
	if err != nil || !e.IsUniversal(der.TagBitString) {
		return 0, true, malformed("key usage extension")
	}
	bits, _, err := e.BitString()
	if err != nil {
		return 0, true, malformed("key usage extension")
	}
	// RFC 5280 4.2.1.3: nine bits, digitalSignature first.
	for i := range 9 {
		if i/8 < len(bits) && bits[i/8]&(0x80>>(i%8)) != 0 {
			usage |= 1 << i
		}
	}
	return usage, true, nil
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
	return ParseCertificate(c.Raw)
}

// ParseCertificate reads one certificate. BER length forms are accepted, since
// the signature is checked over the received octets; nothing may follow the
// certificate. The result aliases a copy of data.
func ParseCertificate(data []byte) (*Certificate, error) {
	bad := malformed("certificate")
	if len(data) > maxCertificateSize {
		return nil, errs.New(errs.ErrLimit, "pkix: certificate too large")
	}
	data = slices.Clone(data)
	e, err := parseOptions.Decode(data)
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkix: malformed certificate", err)
	}
	top, err := e.Children()
	if !e.IsUniversal(der.TagSequence) || err != nil || len(top) != 3 ||
		!top[0].IsUniversal(der.TagSequence) || !top[2].IsUniversal(der.TagBitString) {
		return nil, bad
	}
	c := &Certificate{Raw: e.Raw, RawTBS: top[0].Raw, Version: 1}
	if c.SignatureAlgorithm, err = ParseAlgorithmIdentifier(top[1]); err != nil {
		return nil, bad
	}
	sig, unused, err := top[2].BitString()
	if err != nil || unused != 0 {
		return nil, bad
	}
	c.Signature = sig

	f, err := top[0].Children()
	if err != nil {
		return nil, bad
	}
	if len(f) > 0 && f[0].IsContext(0) {
		v, err := f[0].Explicit()
		if err != nil || !v.IsUniversal(der.TagInteger) {
			return nil, bad
		}
		n, err := v.Int64()
		if err != nil || n < 0 || n > 2 {
			return nil, bad
		}
		c.Version, f = int(n)+1, f[1:]
	}
	if len(f) < 6 || !f[0].IsUniversal(der.TagInteger) {
		return nil, bad
	}
	if c.SerialNumber, err = f[0].BigInt(); err != nil {
		return nil, bad
	}
	// RFC 5280 4.1.1.2: the signed copy of the algorithm must match the outer
	// one, or the outer one is not covered by the signature.
	inner, err := ParseAlgorithmIdentifier(f[1])
	if err != nil || !inner.Equal(c.SignatureAlgorithm) {
		return nil, bad
	}
	if c.Issuer, err = nameOf(f[2]); err != nil {
		return nil, err
	}
	validity, err := f[3].Children()
	if !f[3].IsUniversal(der.TagSequence) || err != nil || len(validity) != 2 {
		return nil, bad
	}
	if c.NotBefore, err = validity[0].Time(); err != nil {
		return nil, bad
	}
	if c.NotAfter, err = validity[1].Time(); err != nil {
		return nil, bad
	}
	if c.Subject, err = nameOf(f[4]); err != nil {
		return nil, err
	}
	if c.PublicKey, err = publicKeyOf(f[5]); err != nil {
		return nil, err
	}
	// issuerUniqueID [1], subjectUniqueID [2], extensions [3].
	last := uint32(0)
	for _, x := range f[6:] {
		if x.Class != der.ClassContext || x.Tag <= last || x.Tag > 3 {
			return nil, bad
		}
		last = x.Tag
		if x.Tag == 3 {
			if c.Extensions, err = extensionsOf(x); err != nil {
				return nil, err
			}
		}
	}
	return c, nil
}

func extensionsOf(wrapper der.Element) ([]Extension, error) {
	bad := malformed("extensions")
	seq, err := wrapper.Explicit()
	if err != nil || !seq.IsUniversal(der.TagSequence) {
		return nil, bad
	}
	list, err := seq.Children()
	if err != nil || len(list) > maxExtensions {
		return nil, bad
	}
	out := make([]Extension, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, item := range list {
		f, err := item.Children()
		if !item.IsUniversal(der.TagSequence) || err != nil || len(f) < 2 || len(f) > 3 {
			return nil, bad
		}
		var x Extension
		if x.ID, err = oidOf(f[0]); err != nil {
			return nil, bad
		}
		// RFC 5280 4.2: at most one instance of an extension.
		if key := x.ID.String(); seen[key] {
			return nil, bad
		} else {
			seen[key] = true
		}
		if len(f) == 3 {
			if !f[1].IsUniversal(der.TagBoolean) {
				return nil, bad
			}
			if x.Critical, err = f[1].Bool(); err != nil {
				return nil, bad
			}
		}
		v := f[len(f)-1]
		if !v.IsUniversal(der.TagOctetString) {
			return nil, bad
		}
		if x.Value, err = v.OctetString(); err != nil {
			return nil, bad
		}
		out = append(out, x)
	}
	return out, nil
}
