// Package pkcs8 reads and writes private keys and public keys: PKCS #8
// PrivateKeyInfo and OneAsymmetricKey (RFC 5958), EncryptedPrivateKeyInfo
// with the password schemes of RFC 8018 and RFC 7292, the older PKCS #1,
// SEC 1 and DSA forms, their PEM encodings and SubjectPublicKeyInfo.
//
// It does what crypto/x509 does for PKCS #8, and also reads and writes keys
// that package has no type for (Ed448, X448 and Brainpool), keeps the fields
// of a key it does not know, and handles encrypted keys.
package pkcs8

import (
	"crypto"
	"encoding/asn1"
	"slices"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// Options bounds the work done on untrusted input. The zero value has the
// default limits, and the functions of the same names as its methods use it.
type Options struct {
	Limits policy.Limits
}

func (o Options) limits() policy.Limits { return o.Limits.WithDefaults() }

func (o Options) decode(data []byte) (der.Element, error) {
	l := o.limits()
	if int64(len(data)) > l.MaxContentSize {
		return der.Element{}, errs.New(errs.ErrLimit, "pkcs8: input too large")
	}
	e, err := der.Options{MaxDepth: l.MaxDepth, MaxElements: l.MaxElements}.Decode(data)
	if err != nil {
		return der.Element{}, errs.Wrap(errs.ErrFormat, "pkcs8: malformed key", err)
	}
	return e, nil
}

func malformed(what string) error { return errs.New(errs.ErrFormat, "pkcs8: malformed "+what) }

// sequence returns the elements of a SEQUENCE.
func sequence(e der.Element) ([]der.Element, error) {
	if !e.IsUniversal(der.TagSequence) {
		return nil, malformed("key")
	}
	f, err := e.Children()
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkcs8: malformed key", err)
	}
	return f, nil
}

// maxAttributes bounds the attributes of one key.
const maxAttributes = 64

// Attribute is one attribute of a private key.
type Attribute struct {
	Type asn1.ObjectIdentifier
	// Values holds the complete encoding of each value.
	Values [][]byte
}

// PrivateKeyInfo is a private key as RFC 5958 stores it. It holds secrets.
type PrivateKeyInfo struct {
	// Raw is the whole structure as received, or as built by this package.
	Raw []byte `json:"-"`
	// Version is 0 (PKCS #8) or 1 (OneAsymmetricKey with a public key).
	Version int
	// Algorithm names the kind of key.
	Algorithm pkix.AlgorithmIdentifier
	// PrivateKey is the content of the privateKey field, whose form depends
	// on the algorithm.
	PrivateKey []byte `json:"-"`
	Attributes []Attribute
	// PublicKey is the content of the publicKey bit string, nil when absent.
	// [PrivateKeyInfo.Key] derives the public key from the private one and
	// does not use this field.
	PublicKey []byte
	// Warnings says what was weak or legacy in the password protection of the
	// encrypted key this was read from: the decisions of policy.Standard that
	// are not Accepted. Reading enforces none of them, so one may be Rejected.
	// It is nil for a key that was not encrypted.
	Warnings []policy.Decision
}

// String does not show the key, so that printing or logging does not leak it.
func (PrivateKeyInfo) String() string { return "pkcs8.PrivateKeyInfo" }

// GoString does the same for %#v.
func (v PrivateKeyInfo) GoString() string { return v.String() }

// Parse reads an unencrypted PrivateKeyInfo, DER or BER. It reads a key of
// any algorithm; [PrivateKeyInfo.Key] says whether it can be used.
func Parse(data []byte) (*PrivateKeyInfo, error) { return Options{}.Parse(data) }

// Parse is [Parse] under the limits of o.
func (o Options) Parse(data []byte) (*PrivateKeyInfo, error) {
	if int64(len(data)) > o.limits().MaxContentSize {
		return nil, errs.New(errs.ErrLimit, "pkcs8: input too large")
	}
	data = slices.Clone(data)
	e, err := o.decode(data)
	if err != nil {
		return nil, err
	}
	f, err := sequence(e)
	if err != nil {
		return nil, err
	}
	if len(f) < 3 || !f[0].IsUniversal(der.TagInteger) || !f[2].IsUniversal(der.TagOctetString) {
		return nil, malformed("private key")
	}
	k := &PrivateKeyInfo{Raw: e.Raw}
	v, err := f[0].Int64()
	if err != nil || v < 0 || v > 1 {
		return nil, malformed("private key version")
	}
	k.Version = int(v)
	if k.Algorithm, err = pkix.ParseAlgorithmIdentifier(f[1]); err != nil {
		return nil, malformed("private key algorithm")
	}
	if k.PrivateKey, err = f[2].OctetString(); err != nil {
		return nil, malformed("private key")
	}
	rest := f[3:]
	if len(rest) > 0 && rest[0].IsContext(0) {
		if k.Attributes, err = attributes(rest[0]); err != nil {
			return nil, err
		}
		rest = rest[1:]
	}
	if len(rest) > 0 && rest[0].IsContext(1) {
		// RFC 5958 2: a public key means version 2, encoded as 1.
		p := rest[0]
		if k.Version != 1 || p.Constructed || len(p.Content) < 1 || p.Content[0] != 0 {
			return nil, malformed("private key: public key field")
		}
		k.PublicKey = p.Content[1:]
		rest = rest[1:]
	}
	if len(rest) != 0 {
		return nil, malformed("private key")
	}
	return k, nil
}

func attributes(e der.Element) ([]Attribute, error) {
	bad := malformed("private key attributes")
	if !e.Constructed {
		return nil, bad
	}
	list, err := e.Children()
	if err != nil || len(list) > maxAttributes {
		return nil, bad
	}
	out := make([]Attribute, 0, len(list))
	for _, item := range list {
		f, err := sequence(item)
		if err != nil || len(f) != 2 || !f[0].IsUniversal(der.TagOID) || !f[1].IsUniversal(der.TagSet) {
			return nil, bad
		}
		var a Attribute
		if a.Type, err = f[0].OID(); err != nil {
			return nil, bad
		}
		values, err := f[1].Children()
		if err != nil || len(values) == 0 || len(values) > maxAttributes {
			return nil, bad
		}
		for _, v := range values {
			a.Values = append(a.Values, v.Raw)
		}
		out = append(out, a)
	}
	return out, nil
}

// build encodes a version 0 structure.
func build(alg asn1.ObjectIdentifier, params, private []byte) (*PrivateKeyInfo, error) {
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Int64(0)
		algorithmIdentifier(b, alg, params)
		b.OctetString(private)
	})
	out, err := b.Bytes()
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkcs8: cannot encode the key", err)
	}
	return Parse(out)
}

func algorithmIdentifier(b *der.Builder, alg asn1.ObjectIdentifier, params []byte) {
	b.Sequence(func(b *der.Builder) {
		b.OID(alg)
		b.Raw(params)
	})
}

// New returns the PrivateKeyInfo of a private key of a type [Marshal] takes.
// With includePublicKey it is a version 1 structure that also carries the
// public key, which some software cannot read.
func New(key crypto.PrivateKey, includePublicKey bool) (*PrivateKeyInfo, error) {
	encoded, err := Marshal(key)
	if err != nil {
		return nil, err
	}
	k, err := Parse(encoded)
	if err != nil || !includePublicKey {
		return k, err
	}
	spki, err := k.MarshalPublicKey()
	if err != nil {
		return nil, err
	}
	pub, err := pkix.ParsePublicKeyInfo(spki)
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Int64(1)
		algorithmIdentifier(b, k.Algorithm.Algorithm, k.Algorithm.Parameters)
		b.OctetString(k.PrivateKey)
		b.Primitive(der.ClassContext, 1, append([]byte{0}, pub.PublicKey...))
	})
	out, err := b.Bytes()
	if err != nil {
		return nil, errs.Wrap(errs.ErrFormat, "pkcs8: cannot encode the key", err)
	}
	return Parse(out)
}
