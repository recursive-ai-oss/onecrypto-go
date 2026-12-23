package hwkeys

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"math/big"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/hwkeys/internal/pkcs11"
	"recursiveai.org/go/onecrypto/pkix"
)

// The most objects one search returns, and the most octets kept of them
// together.
const (
	maxObjects = 4096
	maxTotal   = 16 << 20
)

// KeyType is the kind of a key on a token.
type KeyType int

// The key types.
const (
	KeyOther KeyType = iota
	KeyRSA
	KeyEC
	// KeyEdwards is Ed25519 or Ed448.
	KeyEdwards
	// KeyMontgomery is X25519 or X448, which are listed but not opened.
	KeyMontgomery
)

func (t KeyType) String() string {
	switch t {
	case KeyRSA:
		return "RSA"
	case KeyEC:
		return "EC"
	case KeyEdwards:
		return "Edwards"
	case KeyMontgomery:
		return "Montgomery"
	}
	return "other"
}

// Query selects objects on a token. An empty field matches anything.
type Query struct {
	// Label and ID are CKA_LABEL and CKA_ID.
	Label string
	ID    []byte
	// PublicKey, for [Session.Key] only and refused elsewhere, is the public key of the
	// private key wanted, for a token that holds no copy of it. Nothing can check it
	// against the private key: a wrong one shows as signatures that do not
	// verify.
	PublicKey crypto.PublicKey
}

func (q Query) template(class uint64, l *pkcs11.Lib) []pkcs11.Attribute {
	t := []pkcs11.Attribute{l.Ulong(pkcs11.CKAClass, class)}
	if q.Label != "" {
		t = append(t, pkcs11.Attribute{Type: pkcs11.CKALabel, Value: []byte(q.Label)})
	}
	if len(q.ID) != 0 {
		t = append(t, pkcs11.Attribute{Type: pkcs11.CKAID, Value: q.ID})
	}
	return t
}

// KeyInfo describes a private key on a token. Sign, Decrypt and Derive are what
// the key says it may be used for.
type KeyInfo struct {
	Label                 string
	ID                    []byte
	Type                  KeyType
	Sign, Decrypt, Derive bool
}

// attributes reads attributes of one object; the module is locked. It keeps the
// first error.
type attributes struct {
	l               *pkcs11.Lib
	session, object uint64
	err             error
}

func (a *attributes) bytes(t uint64) []byte {
	if a.err != nil {
		return nil
	}
	v, _, err := a.l.GetAttribute(a.session, a.object, t)
	a.err = err
	return v
}

func (a *attributes) bool(t uint64) bool {
	v := a.bytes(t)
	return len(v) == 1 && v[0] != 0
}

func (a *attributes) ulong(t uint64) (uint64, bool) { return a.l.ReadUlong(a.bytes(t)) }

func (a *attributes) keyInfo() KeyInfo {
	info := KeyInfo{Label: string(a.bytes(pkcs11.CKALabel)), ID: a.bytes(pkcs11.CKAID),
		Sign: a.bool(pkcs11.CKASign), Decrypt: a.bool(pkcs11.CKADecrypt), Derive: a.bool(pkcs11.CKADerive)}
	if t, ok := a.ulong(pkcs11.CKAKeyType); ok {
		switch t {
		case pkcs11.CKKRSA:
			info.Type = KeyRSA
		case pkcs11.CKKEC:
			info.Type = KeyEC
		case pkcs11.CKKECEdwards:
			info.Type = KeyEdwards
		case pkcs11.CKKECMontgomery:
			info.Type = KeyMontgomery
		}
	}
	return info
}

// Keys lists the private keys that match q. Most tokens show none before
// [Session.Login].
func (s *Session) Keys(q Query) ([]KeyInfo, error) {
	if q.PublicKey != nil {
		return nil, errQueryPublicKey
	}
	var out []KeyInfo
	err := s.use(func(l *pkcs11.Lib) error {
		found, err := l.FindObjects(s.handle, q.template(pkcs11.CKOPrivateKey, l), maxObjects)
		if err != nil {
			return err
		}
		total := 0
		for _, h := range found {
			a := &attributes{l: l, session: s.handle, object: h}
			info := a.keyInfo()
			if a.err != nil {
				return a.err
			}
			if total += len(info.Label) + len(info.ID); total > maxTotal {
				return fail(Limit, "the labels of the keys on the token are too large together")
			}
			out = append(out, info)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Key opens the one private key that matches q. Several matches are an error,
// never a choice: its reason is [AmbiguousKey]. None gives [KeyNotFound], or
// [NotLoggedIn] where the token shows none before [Session.Login]. A key that
// asks for the PIN before each use (CKA_ALWAYS_AUTHENTICATE) is refused.
//
// The public key is q.PublicKey. Without that, an RSA key's is read from the
// private key object itself. Otherwise it comes from the public key objects and
// the certificates with the same CKA_ID. Any two of those that hold different
// keys are an error, since there is no telling which belongs to the private key.
//
// An RSA modulus of fewer than 64 octets is refused.
func (s *Session) Key(q Query) (Key, error) {
	var out Key
	err := s.use(func(l *pkcs11.Lib) error {
		found, err := l.FindObjects(s.handle, q.template(pkcs11.CKOPrivateKey, l), maxObjects)
		if err != nil {
			return err
		}
		switch {
		case len(found) == 0:
			return s.noKey(l)
		case len(found) > 1:
			return fail(AmbiguousKey, "several private keys match the query")
		}
		out, err = s.open(l, found[0], q.PublicKey)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// FindKey opens the private key of cert. The token has to hold the
// certificate, under the CKA_ID of its key. An RSA key has to have the modulus
// and the exponent of the certificate. Of any other key only the signatures can
// tell: each is checked against the certificate's public key, so that a key that
// is not the certificate's fails at its first signature.
//
// A certificate that crypto/x509 does not read, as with a Brainpool key, is
// opened with [Session.Key] and [Query.PublicKey]. Where no private key goes
// with the certificate the reasons are those of [Session.Key].
func (s *Session) FindKey(cert *x509.Certificate) (Key, error) {
	if cert == nil || len(cert.Raw) == 0 {
		return nil, fail(Argument, "a parsed certificate is needed")
	}
	parsed, err := pkix.ParseCertificate(cert.Raw, nil)
	if err != nil {
		return nil, err
	}
	pub, err := parsed.PublicKey.Key()
	if err != nil {
		return nil, err
	}
	var kind KeyType
	switch pub.(type) {
	case *rsa.PublicKey:
		kind = KeyRSA
	case *ecdsa.PublicKey, *brainpool.PublicKey:
		kind = KeyEC
	case ed25519.PublicKey, ed448.PublicKey:
		kind = KeyEdwards
	default:
		return nil, fail(Algorithm, "keys of this type are not used")
	}
	var out Key
	err = s.use(func(l *pkcs11.Lib) error {
		template := append(Query{}.template(pkcs11.CKOCertificate, l), pkcs11.Attribute{Type: pkcs11.CKAValue, Value: cert.Raw})
		certs, err := l.FindObjects(s.handle, template, maxObjects)
		if err != nil {
			return err
		}
		seen := map[string]bool{}
		var found []uint64
		for _, c := range certs {
			a := &attributes{l: l, session: s.handle, object: c}
			value, id := a.bytes(pkcs11.CKAValue), a.bytes(pkcs11.CKAID)
			if a.err != nil {
				return a.err
			}
			if !bytes.Equal(value, cert.Raw) || len(id) == 0 || seen[string(id)] {
				continue
			}
			seen[string(id)] = true
			keys, err := l.FindObjects(s.handle, Query{ID: id}.template(pkcs11.CKOPrivateKey, l), maxObjects)
			if err != nil {
				return err
			}
			for _, h := range keys {
				k := &attributes{l: l, session: s.handle, object: h}
				fits := k.keyInfo().Type == kind
				if p, ok := pub.(*rsa.PublicKey); ok && fits {
					modulus := bytes.TrimLeft(k.bytes(pkcs11.CKAModulus), "\x00")
					exponent := bytes.TrimLeft(k.bytes(pkcs11.CKAPublicExponent), "\x00")
					fits = (len(modulus) == 0 || bytes.Equal(modulus, p.N.Bytes())) &&
						(len(exponent) == 0 || bytes.Equal(exponent, big.NewInt(int64(p.E)).Bytes()))
				}
				if k.err != nil {
					return k.err
				}
				if fits {
					found = append(found, h)
				}
			}
		}
		switch {
		case len(found) == 0:
			return s.noKey(l)
		case len(found) > 1:
			return fail(AmbiguousKey, "several private keys go with the certificate")
		}
		out, err = s.open(l, found[0], pub)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// noKey says why no private key was found. It is called with the module locked.
func (s *Session) noKey(l *pkcs11.Lib) error {
	state, err := l.GetSessionInfo(s.handle)
	if err != nil {
		return err
	}
	// CKS_RO_USER_FUNCTIONS and CKS_RW_USER_FUNCTIONS.
	if state != 1 && state != 3 {
		token, err := l.GetTokenInfo(s.slot.ID)
		if err != nil {
			return err
		}
		if token.Flags&pkcs11.CKFLoginRequired != 0 {
			return fail(NotLoggedIn, "no matching private key is visible before Session.Login")
		}
	}
	return fail(KeyNotFound, "no private key matches")
}

// open is called with the module locked.
func (s *Session) open(l *pkcs11.Lib, h uint64, pub crypto.PublicKey) (Key, error) {
	a := &attributes{l: l, session: s.handle, object: h}
	info := a.keyInfo()
	always := a.bool(pkcs11.CKAAlwaysAuthenticate)
	if a.err != nil {
		return nil, a.err
	}
	if always {
		return nil, fail(NotAllowed, "the key asks for the PIN before each use, which is not supported")
	}
	if info.Type != KeyRSA && info.Type != KeyEC && info.Type != KeyEdwards {
		return nil, fail(Algorithm, info.Type.String()+" keys are not supported")
	}
	if pub == nil {
		var err error
		if pub, err = s.publicKey(l, a, info); err != nil {
			return nil, err
		}
	}
	base := keyBase{session: s, object: h, info: info, public: pub}
	switch p := pub.(type) {
	case *rsa.PublicKey:
		if info.Type == KeyRSA && p != nil && p.N != nil {
			if (p.N.BitLen()+7)/8 < minModulus {
				return nil, errSmallModulus
			}
			return &RSAKey{keyBase: base, public: p}, nil
		}
	case *ecdsa.PublicKey:
		if info.Type == KeyEC && p != nil && p.Curve != nil {
			return &ECKey{keyBase: base}, nil
		}
	case *brainpool.PublicKey:
		if info.Type == KeyEC && p != nil {
			return &ECKey{keyBase: base}, nil
		}
	case ed25519.PublicKey:
		if info.Type == KeyEdwards && len(p) == ed25519.PublicKeySize {
			return &EdKey{keyBase: base}, nil
		}
	case ed448.PublicKey:
		if info.Type == KeyEdwards && len(p) == ed448.PublicKeySize {
			return &EdKey{keyBase: base}, nil
		}
	}
	return nil, fail(BadPublicKey, "the public key is not of the private key's kind")
}

// publicKey finds the public half of the private key that a reads.
func (s *Session) publicKey(l *pkcs11.Lib, a *attributes, info KeyInfo) (crypto.PublicKey, error) {
	// An RSA private key object holds its own public half. Anyone who can write
	// to the token can add other objects with its ID.
	var modulus []byte
	if info.Type == KeyRSA {
		modulus = a.bytes(pkcs11.CKAModulus)
		if pub := rsaPublic(modulus, a.bytes(pkcs11.CKAPublicExponent)); pub != nil {
			return pub, nil
		}
		modulus = bytes.TrimLeft(modulus, "\x00")
	}
	params := a.bytes(pkcs11.CKAECParams)
	if a.err != nil {
		return nil, a.err
	}
	var found crypto.PublicKey
	// agree reports false when pub is another key than one seen before.
	agree := func(pub crypto.PublicKey) bool {
		// A public key with another modulus than the private key's is not its.
		if p, ok := pub.(*rsa.PublicKey); ok && len(modulus) != 0 && !bytes.Equal(p.N.Bytes(), modulus) {
			return true
		}
		if found == nil {
			found = pub
			return true
		}
		same, ok := found.(interface{ Equal(crypto.PublicKey) bool })
		return ok && same.Equal(pub)
	}
	if len(info.ID) == 0 {
		return nil, errNoPublicKey
	}
	t := append(Query{ID: info.ID}.template(pkcs11.CKOPublicKey, l), a.keyTypeAttribute(info.Type))
	objects, err := l.FindObjects(s.handle, t, maxObjects)
	if err != nil {
		return nil, err
	}
	for _, h := range objects {
		o := &attributes{l: l, session: s.handle, object: h}
		pub := o.publicKey(info.Type, params)
		if o.err != nil {
			return nil, o.err
		}
		if pub != nil && !agree(pub) {
			return nil, errPublicKeys
		}
	}
	// The certificates are read even when there is a public key object: either
	// can have been added by someone else.
	certs, err := s.certificates(l, Query{ID: info.ID})
	if err != nil {
		return nil, err
	}
	for _, c := range certs {
		parsed, err := pkix.ParseCertificate(c.Raw, nil)
		if err != nil {
			continue
		}
		if pub, err := parsed.PublicKey.Key(); err == nil && !agree(pub) {
			return nil, errPublicKeys
		}
	}
	if found != nil {
		return found, nil
	}
	return nil, errNoPublicKey
}

var (
	errNoPublicKey = fail(BadPublicKey, "the token holds none for the private key; give it in the query")
	errPublicKeys  = fail(BadPublicKey,
		"the public key objects and certificates with the ID of the private key hold different keys; give the right one in the query")
	errSmallModulus   = fail(Algorithm, "an RSA modulus of fewer than 64 octets is not used")
	errQueryPublicKey = fail(Argument, "Query.PublicKey is for Session.Key only")
)

// publicKey reads the public key of the object a, or returns nil. params is
// the CKA_EC_PARAMS of the key pair, read from the object when nil.
func (a *attributes) publicKey(t KeyType, params []byte) crypto.PublicKey {
	if t == KeyRSA {
		return rsaPublic(a.bytes(pkcs11.CKAModulus), a.bytes(pkcs11.CKAPublicExponent))
	}
	if params == nil {
		params = a.bytes(pkcs11.CKAECParams)
	}
	return ecPublic(t, params, a.bytes(pkcs11.CKAECPoint))
}

func (a *attributes) keyTypeAttribute(t KeyType) pkcs11.Attribute {
	k := uint64(pkcs11.CKKRSA)
	switch t {
	case KeyEC:
		k = pkcs11.CKKEC
	case KeyEdwards:
		k = pkcs11.CKKECEdwards
	}
	return a.l.Ulong(pkcs11.CKAKeyType, k)
}

// The smallest and the largest RSA modulus used, in octets.
const (
	minModulus = 64
	maxModulus = 2048
)

// rsaPublic returns nil for values that are no RSA public key. They are public,
// so math/big is safe here.
func rsaPublic(modulus, exponent []byte) crypto.PublicKey {
	modulus = bytes.TrimLeft(modulus, "\x00")
	exponent = bytes.TrimLeft(exponent, "\x00")
	if len(modulus) < minModulus || len(modulus) > maxModulus || modulus[len(modulus)-1]&1 == 0 ||
		len(exponent) == 0 || len(exponent) > 4 {
		return nil
	}
	e := new(big.Int).SetBytes(exponent).Uint64()
	if e < 3 || e > 1<<31-1 || e&1 == 0 {
		return nil
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: int(e)}
}

var (
	oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidEd448   = asn1.ObjectIdentifier{1, 3, 101, 113}
)

// curveName reads CKA_EC_PARAMS: an object identifier or, for Edwards curves, a
// printable string (PKCS #11 v3.1 6.3.3).
func curveName(params []byte) (asn1.ObjectIdentifier, string) {
	var oid asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(params, &oid); err == nil && len(rest) == 0 {
		return oid, ""
	}
	var name string
	if rest, err := asn1.Unmarshal(params, &name); err == nil && len(rest) == 0 {
		return nil, name
	}
	return nil, ""
}

// point reads CKA_EC_POINT, which holds the point of size octets either as it
// is or in a DER OCTET STRING.
func point(value []byte, size int) []byte {
	if len(value) == size {
		return value
	}
	var inner []byte
	if rest, err := asn1.Unmarshal(value, &inner); err == nil && len(rest) == 0 && len(inner) == size {
		return inner
	}
	return nil
}

type nistCurve struct {
	oid   asn1.ObjectIdentifier
	curve elliptic.Curve
	ecdh  ecdh.Curve
}

var nistCurves = []nistCurve{
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}, elliptic.P256(), ecdh.P256()},
	{asn1.ObjectIdentifier{1, 3, 132, 0, 34}, elliptic.P384(), ecdh.P384()},
	{asn1.ObjectIdentifier{1, 3, 132, 0, 35}, elliptic.P521(), ecdh.P521()},
}

func brainpoolCurves() []*brainpool.Curve {
	return []*brainpool.Curve{brainpool.P256r1(), brainpool.P384r1(), brainpool.P512r1()}
}

func fieldSize(c elliptic.Curve) int { return (c.Params().BitSize + 7) / 8 }

// ecPublic returns nil for values that are no public key on a curve known here.
func ecPublic(t KeyType, params, value []byte) crypto.PublicKey {
	oid, name := curveName(params)
	if t == KeyEdwards {
		switch {
		case oid.Equal(oidEd25519) || name == "edwards25519":
			if p := point(value, ed25519.PublicKeySize); p != nil {
				return ed25519.PublicKey(bytes.Clone(p))
			}
		case oid.Equal(oidEd448) || name == "edwards448":
			if p := point(value, ed448.PublicKeySize); p != nil {
				return ed448.PublicKey(bytes.Clone(p))
			}
		}
		return nil
	}
	for _, c := range nistCurves {
		if !oid.Equal(c.oid) {
			continue
		}
		n := fieldSize(c.curve)
		p := point(value, 2*n+1)
		if p == nil {
			return nil
		}
		// crypto/ecdh checks that the point is on the curve.
		if _, err := c.ecdh.NewPublicKey(p); err != nil {
			return nil
		}
		return &ecdsa.PublicKey{Curve: c.curve, X: new(big.Int).SetBytes(p[1 : 1+n]), Y: new(big.Int).SetBytes(p[1+n:])}
	}
	for _, c := range brainpoolCurves() {
		if !oid.Equal(c.OID()) {
			continue
		}
		for _, n := range []int{32, 48, 64} {
			if p := point(value, 2*n+1); p != nil {
				if pub, err := brainpool.NewPublicKey(c, p); err == nil {
					return pub
				}
			}
		}
	}
	return nil
}

// Certificate is a certificate object on a token.
type Certificate struct {
	Label string
	ID    []byte
	// Raw is the DER encoding.
	Raw []byte
	// Certificate is nil where crypto/x509 cannot read Raw.
	Certificate *x509.Certificate
	// PKIXCertificate is set only where Certificate is nil and the pkix package,
	// which reads more, can read Raw. The two go straight into the fields of
	// the same names of cms.Signer.
	PKIXCertificate *pkix.Certificate
}

// Certificates lists the X.509 certificates that match q. A certificate on a
// token is not thereby trusted.
func (s *Session) Certificates(q Query) ([]Certificate, error) {
	if q.PublicKey != nil {
		return nil, errQueryPublicKey
	}
	var out []Certificate
	err := s.use(func(l *pkcs11.Lib) (err error) {
		out, err = s.certificates(l, q)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Session) certificates(l *pkcs11.Lib, q Query) ([]Certificate, error) {
	// CKA_CERTIFICATE_TYPE CKC_X_509 is 0.
	t := append(q.template(pkcs11.CKOCertificate, l), l.Ulong(pkcs11.CKACertificateType, 0))
	found, err := l.FindObjects(s.handle, t, maxObjects)
	if err != nil {
		return nil, err
	}
	var out []Certificate
	total := 0
	for _, h := range found {
		a := &attributes{l: l, session: s.handle, object: h}
		c := Certificate{Label: string(a.bytes(pkcs11.CKALabel)), ID: a.bytes(pkcs11.CKAID), Raw: a.bytes(pkcs11.CKAValue)}
		if a.err != nil {
			return nil, a.err
		}
		if total += len(c.Raw) + len(c.Label) + len(c.ID); total > maxTotal {
			return nil, fail(Limit, "the certificates on the token are too large together")
		}
		if c.Certificate, err = x509.ParseCertificate(c.Raw); err != nil {
			c.Certificate = nil
			c.PKIXCertificate, _ = pkix.ParseCertificate(c.Raw, nil)
		}
		out = append(out, c)
	}
	return out, nil
}

// ImportCertificate stores a certificate, given in DER, on the token. It needs
// a read-write session. Give it the label and ID of its private key, so that
// the two are found together.
func (s *Session) ImportCertificate(der []byte, label string, id []byte) error {
	c, err := pkix.ParseCertificate(der, nil)
	if err != nil {
		return err
	}
	serial, err := asn1.Marshal(c.SerialNumber)
	if err != nil {
		return err
	}
	return s.use(func(l *pkcs11.Lib) error {
		_, err := l.CreateObject(s.handle, []pkcs11.Attribute{
			l.Ulong(pkcs11.CKAClass, pkcs11.CKOCertificate), l.Ulong(pkcs11.CKACertificateType, 0),
			pkcs11.Bool(pkcs11.CKAToken, true),
			{Type: pkcs11.CKALabel, Value: []byte(label)}, {Type: pkcs11.CKAID, Value: id},
			{Type: pkcs11.CKASubject, Value: c.Subject.Raw}, {Type: pkcs11.CKAIssuer, Value: c.Issuer.Raw},
			{Type: pkcs11.CKASerialNumber, Value: serial}, {Type: pkcs11.CKAValue, Value: c.Raw},
		})
		return err
	})
}

// Destroy removes a private key of this session from the token, for good. Its
// public key object and certificates stay. It needs a read-write session.
func (s *Session) Destroy(key Key) error {
	b, err := s.own(key)
	if err != nil {
		return err
	}
	return s.use(func(l *pkcs11.Lib) error {
		if b.ended {
			return errKeyEnded
		}
		if err := l.DestroyObject(s.handle, b.object); err != nil {
			return err
		}
		b.ended = true
		return nil
	})
}

func (s *Session) own(key Key) (*keyBase, error) {
	var b *keyBase
	switch k := key.(type) {
	case *RSAKey:
		if k != nil {
			b = &k.keyBase
		}
	case *ECKey:
		if k != nil {
			b = &k.keyBase
		}
	case *EdKey:
		if k != nil {
			b = &k.keyBase
		}
	}
	if b == nil || b.session != s {
		return nil, fail(Argument, "not a key of this session")
	}
	return b, nil
}

// Curve is an elliptic curve to make a key pair on.
type Curve int

// The curves.
const (
	P256 Curve = iota + 1
	P384
	P521
	BrainpoolP256r1
	BrainpoolP384r1
	BrainpoolP512r1
	Ed25519
)

// KeySpec describes a key pair to make. Set RSABits or Curve.
type KeySpec struct {
	// RSABits is the size of an RSA key, at least 2048. The public exponent
	// is 65537.
	RSABits int
	Curve   Curve
	// Label and ID are given to both objects. An empty ID is filled with 16
	// random octets.
	Label string
	ID    []byte
}

// GenerateKey makes a key pair on the token, which needs a read-write session
// and a login. The private key is made sensitive and unextractable. It may
// sign, and decrypt (RSA) or derive (P-256, P-384, P-521 and Brainpool).
func (s *Session) GenerateKey(spec KeySpec) (Key, error) {
	id := bytes.Clone(spec.ID)
	if len(id) == 0 {
		id = make([]byte, 16)
		rand.Read(id)
	}
	var mechanism uint64
	var params []byte
	var err error
	switch {
	case spec.RSABits != 0 && spec.Curve == 0:
		if spec.RSABits < 2048 || spec.RSABits > 8*maxModulus {
			return nil, fail(Argument, "RSA keys are made with 2048 to 16384 bits")
		}
		mechanism = pkcs11.CKMRSAPKCSKeyPairGen
	case spec.RSABits == 0 && spec.Curve >= P256 && spec.Curve <= P521:
		mechanism = pkcs11.CKMECKeyPairGen
		params, err = asn1.Marshal(nistCurves[spec.Curve-P256].oid)
	case spec.RSABits == 0 && spec.Curve >= BrainpoolP256r1 && spec.Curve <= BrainpoolP512r1:
		mechanism = pkcs11.CKMECKeyPairGen
		params, err = asn1.Marshal(brainpoolCurves()[spec.Curve-BrainpoolP256r1].OID())
	case spec.RSABits == 0 && spec.Curve == Ed25519:
		mechanism = pkcs11.CKMECEdwardsKeyPairGen
		params, err = asn1.Marshal(oidEd25519)
	default:
		return nil, fail(Argument, "a key specification names an RSA size or one curve")
	}
	if err != nil {
		return nil, err
	}
	var out Key
	err = s.use(func(l *pkcs11.Lib) error {
		if !s.offers(mechanism) {
			return fail(Algorithm, "the token does not make this kind of key")
		}
		common := []pkcs11.Attribute{pkcs11.Bool(pkcs11.CKAToken, true),
			{Type: pkcs11.CKALabel, Value: []byte(spec.Label)}, {Type: pkcs11.CKAID, Value: id}}
		public := append([]pkcs11.Attribute{pkcs11.Bool(pkcs11.CKAPrivate, false), pkcs11.Bool(pkcs11.CKAVerify, true)}, common...)
		private := append([]pkcs11.Attribute{pkcs11.Bool(pkcs11.CKAPrivate, true), pkcs11.Bool(pkcs11.CKASensitive, true),
			pkcs11.Bool(pkcs11.CKAExtractable, false), pkcs11.Bool(pkcs11.CKASign, true)}, common...)
		switch mechanism {
		case pkcs11.CKMRSAPKCSKeyPairGen:
			public = append(public, pkcs11.Bool(pkcs11.CKAEncrypt, true),
				l.Ulong(pkcs11.CKAModulusBits, uint64(spec.RSABits)),
				pkcs11.Attribute{Type: pkcs11.CKAPublicExponent, Value: []byte{1, 0, 1}})
			private = append(private, pkcs11.Bool(pkcs11.CKADecrypt, true))
		case pkcs11.CKMECKeyPairGen:
			public = append(public, pkcs11.Attribute{Type: pkcs11.CKAECParams, Value: params})
			private = append(private, pkcs11.Bool(pkcs11.CKADerive, true))
		default:
			public = append(public, pkcs11.Attribute{Type: pkcs11.CKAECParams, Value: params})
		}
		publicObject, privateObject, err := l.GenerateKeyPair(s.handle, pkcs11.Mechanism{Type: mechanism}, public, private)
		if err != nil {
			return err
		}
		// Read from the object just made: the ID may be that of older keys too.
		kind := KeyRSA
		switch mechanism {
		case pkcs11.CKMECKeyPairGen:
			kind = KeyEC
		case pkcs11.CKMECEdwardsKeyPairGen:
			kind = KeyEdwards
		}
		o := &attributes{l: l, session: s.handle, object: publicObject}
		pub := o.publicKey(kind, params)
		if o.err != nil {
			return o.err
		}
		if pub == nil {
			return fail(Device, "the public key the token made cannot be read")
		}
		out, err = s.open(l, privateObject, pub)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
