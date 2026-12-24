package cms

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"io"
	"time"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/gcm"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/x448"
)

// Recipient is one recipient of a new message. Set exactly one of
// Certificate (or PKIXCertificate), KEK and Password.
type Recipient struct {
	// Certificate of an RSA key (RSAES-OAEP key transport), or of an ECDH key on
	// P-256, P-384, P-521 or a Brainpool curve or an X25519 or X448 key (ephemeral-static key
	// agreement), or of an ML-KEM or composite ML-KEM key (a KEMRecipientInfo,
	// RFC 9629, with HKDF-SHA-256 and AES-256 key wrap).
	// An RSA key gets RSAES-OAEP unless PKCS1v15 is set.
	//
	// The certificate is not validated: whether it is trusted, current and not
	// revoked is the caller's to check. A key usage extension that excludes
	// encryption is refused.
	Certificate *x509.Certificate
	// PKIXCertificate is Certificate in the form that also holds keys
	// crypto/x509 cannot, such as Brainpool and X448. Setting both gives an
	// error matching onecrypto.ErrFormat.
	PKIXCertificate *pkix.Certificate
	// KEK is a key-encryption key of 16, 24 or 32 bytes that both sides hold,
	// named by KeyID, which is required.
	KEK   []byte `json:"-"`
	KeyID []byte
	// PaddedKeyWrap wraps the content key under KEK with RFC 5649 in place of
	// RFC 3394.
	PaddedKeyWrap bool
	// Password derives a key with PBKDF2 and HMAC-SHA-256 (RFC 3211). Anyone
	// holding the message can guess at it offline.
	Password []byte `json:"-"`
	// Iterations is the PBKDF2 iteration count. Zero means
	// DefaultPasswordIterations; less than 1000 is refused.
	Iterations int
	// OAEPHash is the hash of RSAES-OAEP. Zero means SHA-256. SHA-1 is written
	// only when set here, for old readers; the policy judges it as
	// policy.RSAOAEPSHA1, which policy.Strict rejects.
	OAEPHash crypto.Hash
	// SubjectKeyID identifies the certificate by subject key identifier.
	SubjectKeyID bool
	// PKCS1v15 writes RSA PKCS #1 v1.5 key transport instead of RSAES-OAEP,
	// for a recipient that can read nothing else. Avoid it: a recipient that
	// reveals, by an error or by its timing, whether the padding was right can
	// be made to decrypt the content key for an attacker (Bleichenbacher's
	// attack), and RFC 8017 7.2 keeps it only for old applications. It is
	// never used unless set here, the certificate must hold an RSA key, and
	// OAEPHash must be zero. The policy judges it as policy.RSAPKCS1v15Encryption, which
	// policy.Strict rejects.
	PKCS1v15 bool
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Recipient) String() string { return "cms.Recipient" }

// GoString does the same for %#v.
func (v Recipient) GoString() string { return v.String() }

// DefaultPasswordIterations is the PBKDF2 iteration count of a password
// recipient when Recipient.Iterations is zero.
const DefaultPasswordIterations = 600_000

// EncryptOptions controls encryption. A nil *EncryptOptions is the zero
// value.
type EncryptOptions struct {
	// Cipher encrypts the content. Empty means AES-256-GCM, which makes an
	// AuthEnvelopedData, as AES-CCM does; CCM holds the content in memory, up
	// to MaxContentSize. an AES-CBC cipher makes an EnvelopedData, which does
	// not detect alteration.
	Cipher policy.Algorithm
	// ContentType is the type of the content. Empty means id-data.
	ContentType asn1.ObjectIdentifier
	// AuthAttributes are authenticated but not encrypted (AuthEnvelopedData
	// only). The content type is added when it is not id-data (RFC 5083 2.1)
	// and may not be given, nor may a message digest.
	AuthAttributes []Attribute
	// UnprotectedAttributes are neither.
	UnprotectedAttributes []Attribute
	// Policy judges algorithms and keys. Nil means policy.Standard.
	Policy *policy.Policy
	// Rand replaces crypto/rand in tests. It must not be set otherwise. The
	// standard library may ignore it where it makes keys and padding itself.
	Rand io.Reader
}

// encryption is one message being written.
type encryption struct {
	policy *policy.Policy
	limits policy.Limits
	random io.Reader

	cipher      contentCipher
	contentType asn1.ObjectIdentifier
	// key is the content-encryption key, iv the initialization vector or
	// nonce.
	key, iv []byte

	recipients [][]byte // encoded RecipientInfos
	version    int      // of the EnvelopedData
	// authDER is the SET OF authenticated attributes, nil when there are none.
	authDER []byte
	other   []Attribute // unprotected or unauthenticated
}

func optionsOf(opts *EncryptOptions) (EncryptOptions, *encryption) {
	var o EncryptOptions
	if opts != nil {
		o = *opts
	}
	e := &encryption{policy: o.Policy, random: o.Rand, contentType: o.ContentType, other: o.UnprotectedAttributes}
	if e.policy == nil {
		e.policy = stdpolicy.Get()
	}
	e.limits = e.policy.Limits.WithDefaults()
	if e.random == nil {
		e.random = rand.Reader
	}
	if len(e.contentType) == 0 {
		e.contentType = OIDData
	}
	return o, e
}

func (e *encryption) read(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(e.random, b)
	return b, err
}

// allow judges an algorithm for new data.
func (e *encryption) allow(a policy.Algorithm) error {
	return e.policy.Check(a, policy.UseEncrypt, time.Time{}).Err()
}

// setCipher chooses and judges the content cipher.
func (e *encryption) setCipher(name policy.Algorithm) error {
	if name == "" {
		name = policy.AES256GCM
	}
	if err := e.allow(name); err != nil {
		return err
	}
	for _, c := range contentCiphers {
		if c.name != name {
			continue
		}
		if c.isLegacy {
			return errs.New(errs.ErrPolicy, "cms: "+string(name)+" is read and never written")
		}
		e.cipher = c
		var err error
		if e.key, err = e.read(c.keyLen); err != nil {
			return err
		}
		size := aes.BlockSize
		switch {
		case c.isCCM():
			size = ccmNonceSize
		case c.aead:
			size = 12 // RFC 5084 3.2
		}
		e.iv, err = e.read(size)
		return err
	}
	return unsupported("content cipher " + string(name))
}

// checkOtherAttributes refuses attributes that are malformed, repeated or
// reserved.
func checkOtherAttributes(attrs []Attribute, reserved ...asn1.ObjectIdentifier) error {
	seen := map[string]bool{}
	for _, a := range attrs {
		for _, r := range reserved {
			if a.Type.Equal(r) {
				return errs.New(errs.ErrFormat, "cms: attribute "+a.Type.String()+" is written by the library and may not be given")
			}
		}
		if seen[a.Type.String()] || len(a.Values) == 0 {
			return errs.New(errs.ErrFormat, "cms: attribute "+a.Type.String()+" is given twice or has no value")
		}
		seen[a.Type.String()] = true
		for _, v := range a.Values {
			if _, err := (der.Options{DER: true}).Decode(v); err != nil {
				return errs.Wrap(errs.ErrFormat, "cms: attribute "+a.Type.String()+": a value is not DER", err)
			}
		}
	}
	return nil
}

func newEncryption(to []Recipient, opts *EncryptOptions) (*encryption, error) {
	o, e := optionsOf(opts)
	if err := e.setCipher(o.Cipher); err != nil {
		return nil, err
	}
	if err := checkOtherAttributes(o.UnprotectedAttributes); err != nil {
		return nil, err
	}
	if len(o.AuthAttributes) > 0 && !e.cipher.aead {
		return nil, errs.New(errs.ErrFormat, "cms: AuthAttributes need an authenticating cipher")
	}
	if err := checkOtherAttributes(o.AuthAttributes, OIDAttributeContentType, OIDAttributeMessageDigest); err != nil {
		return nil, err
	}
	if e.cipher.aead {
		attrs := o.AuthAttributes
		if !e.contentType.Equal(OIDData) {
			var t der.Builder
			t.OID(e.contentType)
			value, err := t.Bytes()
			if err != nil {
				return nil, err
			}
			attrs = append([]Attribute{{Type: OIDAttributeContentType, Values: [][]byte{value}}}, attrs...)
		}
		if len(attrs) > 0 {
			var b der.Builder
			b.Set(func(b *der.Builder) {
				for _, a := range attrs {
					attributeSet(b, a)
				}
			})
			var err error
			if e.authDER, err = b.Bytes(); err != nil {
				return nil, err
			}
		}
	}
	var err error
	if e.recipients, e.version, err = e.recipientInfos(to, e.key); err != nil {
		return nil, err
	}
	if len(e.other) > 0 && e.version == 0 {
		e.version = 2
	}
	return e, nil
}

// recipientInfos delivers key to every recipient. The version is that of an
// EnvelopedData holding them (RFC 5652 6.1).
func (e *encryption) recipientInfos(to []Recipient, key []byte) (infos [][]byte, version int, err error) {
	if len(to) == 0 {
		return nil, 0, errs.New(errs.ErrFormat, "cms: no recipients")
	}
	if len(to) > e.limits.MaxRecipients {
		return nil, 0, limited("recipient count")
	}
	for i := range to {
		r := &to[i]
		set := 0
		for _, ok := range []bool{r.Certificate != nil || r.PKIXCertificate != nil, r.KEK != nil, r.Password != nil} {
			if ok {
				set++
			}
		}
		if set != 1 {
			return nil, 0, errs.New(errs.ErrFormat, "cms: a recipient needs exactly one of Certificate, KEK and Password")
		}
		var b der.Builder
		var v int
		switch {
		case r.Certificate != nil || r.PKIXCertificate != nil:
			v, err = e.certificateRecipient(&b, r, key)
		case r.KEK != nil:
			v, err = 2, e.kekRecipient(&b, r, key)
		default:
			v, err = 3, e.passwordRecipient(&b, r, key)
		}
		if err != nil {
			return nil, 0, err
		}
		info, err := b.Bytes()
		if err != nil {
			return nil, 0, err
		}
		infos = append(infos, info)
		version = max(version, v)
	}
	return infos, version, nil
}

// certificateRecipient writes a key transport or key agreement entry and
// returns the EnvelopedData version it calls for.
func (e *encryption) certificateRecipient(b *der.Builder, r *Recipient, key []byte) (int, error) {
	c, err := certificateOf(r.Certificate, r.PKIXCertificate)
	if err != nil {
		return 0, err
	}
	pub, err := c.PublicKey.Key()
	if err != nil {
		return 0, err
	}
	if err := e.policy.CheckKey(pub, policy.UseEncrypt, time.Time{}).Err(); err != nil {
		return 0, err
	}
	ski, hasSKI := c.SubjectKeyID()
	if r.SubjectKeyID && (!hasSKI || len(ski) == 0) {
		return 0, errs.New(errs.ErrFormat, "cms: the certificate has no subject key identifier")
	}
	// RFC 5280 4.2.1.3.
	usable := func(u x509.KeyUsage) error {
		allowed, present, err := c.KeyUsage()
		if err != nil {
			return err
		}
		if present && allowed&u == 0 {
			return errs.New(errs.ErrPolicy, "cms: the key usage of the certificate excludes encryption")
		}
		return nil
	}
	issuerAndSerial := func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.Raw(c.Issuer.Raw)
			b.BigInt(c.SerialNumber)
		})
	}
	if _, isRSA := pub.(*rsa.PublicKey); r.PKCS1v15 && !isRSA {
		return 0, errs.New(errs.ErrFormat, "cms: PKCS #1 v1.5 key transport needs an RSA key")
	}
	if a := kemAlgorithm(pub); a != nil {
		// RFC 9935 5: these keys are for key encipherment.
		if err := usable(x509.KeyUsageKeyEncipherment); err != nil {
			return 0, err
		}
		var shared, ciphertext []byte
		switch k := pub.(type) {
		case *mlkem.EncapsulationKey:
			shared, ciphertext = k.Encapsulate()
		case *composite.EncapsulationKey:
			if shared, ciphertext, err = k.Encapsulate(); err != nil {
				return 0, err
			}
		default:
			return 0, unsupported("recipient key type")
		}
		// RFC 5652 6.1: an other recipient makes the version 3.
		return 3, e.kemRecipient(b, r, a, shared, ciphertext, key, ski, issuerAndSerial)
	}
	var agreement crypto.PublicKey
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if err := usable(x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment); err != nil {
			return 0, err
		}
		return e.transportRecipient(b, r, k, key, ski, issuerAndSerial)
	case *ecdsa.PublicKey:
		if agreement, err = k.ECDH(); err != nil {
			return 0, errs.Wrap(errs.ErrUnsupported, "cms: recipient curve", err)
		}
	case *ecdh.PublicKey:
		agreement = k
	case *x448.PublicKey:
		agreement = k
	case *brainpool.PublicKey:
		agreement = k
	default:
		return 0, unsupported("recipient key type")
	}
	if err := usable(x509.KeyUsageKeyAgreement); err != nil {
		return 0, err
	}
	return 2, e.agreementRecipient(b, r, agreement, key, ski, issuerAndSerial)
}

func (e *encryption) transportRecipient(b *der.Builder, r *Recipient, pub *rsa.PublicKey, key, ski []byte, issuerAndSerial func(*der.Builder)) (int, error) {
	if r.PKCS1v15 {
		return e.pkcs1v15Recipient(b, r, pub, key, ski, issuerAndSerial)
	}
	h := r.OAEPHash
	if h == 0 {
		h = crypto.SHA256
	}
	switch h {
	case crypto.SHA1, crypto.SHA256, crypto.SHA384, crypto.SHA512:
	default:
		return 0, unsupported("RSAES-OAEP hash")
	}
	// SHA-1 is written only when asked for by name, and judged as what it is
	// here.
	judged := hashAlgorithm(h)
	if h == crypto.SHA1 {
		judged = policy.RSAOAEPSHA1
	}
	if err := e.allow(judged); err != nil {
		return 0, err
	}
	encrypted, err := rsa.EncryptOAEP(h.New(), e.random, pub, key, nil)
	if err != nil {
		return 0, errs.Wrap(errs.ErrUnsupported, "cms: RSAES-OAEP", err)
	}
	hash := func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			for _, d := range digestOIDs {
				if d.hash == h {
					b.OID(d.oid)
				}
			}
			b.Null()
		})
	}
	return keyTransport(b, r, ski, issuerAndSerial, func(b *der.Builder) {
		b.OID(oidRSAESOAEP)
		b.Sequence(func(b *der.Builder) {
			// SHA-1 is the default of both fields, and DER leaves defaults out
			// (RFC 4055 4.1).
			if h == crypto.SHA1 {
				return
			}
			b.Explicit(0, hash)
			b.Explicit(1, func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.OID(oidMGF1)
					hash(b)
				})
			})
		})
	}, encrypted), nil
}

func (e *encryption) pkcs1v15Recipient(b *der.Builder, r *Recipient, pub *rsa.PublicKey, key, ski []byte, issuerAndSerial func(*der.Builder)) (int, error) {
	if r.OAEPHash != 0 {
		return 0, errs.New(errs.ErrFormat, "cms: OAEPHash does not apply to PKCS #1 v1.5 key transport")
	}
	if err := e.allow(policy.RSAPKCS1v15Encryption); err != nil {
		return 0, err
	}
	encrypted, err := rsa.EncryptPKCS1v15(e.random, pub, key)
	if err != nil {
		return 0, errs.Wrap(errs.ErrUnsupported, "cms: PKCS #1 v1.5", err)
	}
	return keyTransport(b, r, ski, issuerAndSerial, func(b *der.Builder) {
		// RFC 3370 4.2.1: the parameters are NULL.
		b.OID(oidRSAEncryption)
		b.Null()
	}, encrypted), nil
}

// keyTransport writes a KeyTransRecipientInfo and returns the EnvelopedData
// version it calls for.
func keyTransport(b *der.Builder, r *Recipient, ski []byte, issuerAndSerial, algorithm func(*der.Builder), encrypted []byte) int {
	// RecipientInfo and EnvelopedData versions (RFC 5652 6.2.1, 6.1).
	version, message := 0, 0
	if r.SubjectKeyID {
		version, message = 2, 2
	}
	b.Sequence(func(b *der.Builder) {
		b.Int64(int64(version))
		if r.SubjectKeyID {
			b.Primitive(der.ClassContext, 0, ski)
		} else {
			issuerAndSerial(b)
		}
		b.Sequence(algorithm)
		b.OctetString(encrypted)
	})
	return message
}

// wrapFor returns the AES key wrap for a key-encryption key of n bytes.
func wrapFor(n int, padded bool) (keyWrap, bool) {
	for _, w := range keyWraps {
		if !w.triple && w.keyLen == n && w.padded == padded {
			return w, true
		}
	}
	return keyWrap{}, false
}

// kekSize is the size of the key-encryption key made for a content key.
func kekSize(key []byte) int { return min(len(key), 32) }

func (e *encryption) agreementRecipient(b *der.Builder, r *Recipient, pub crypto.PublicKey, key, ski []byte, issuerAndSerial func(*der.Builder)) error {
	// The KDF of each curve: ANSI X9.63 with the hash of its strength for the
	// NIST curves (RFC 5753), HKDF for X25519 and X448 (RFC 8418).
	var h crypto.Hash
	var kdf asn1.ObjectIdentifier
	originator, montgomery := oidECPublicKey, false
	// agree makes the ephemeral key pair and the shared secret.
	var agree func() (ephemeral, secret []byte, err error)
	switch pub := pub.(type) {
	case *ecdh.PublicKey:
		switch pub.Curve() {
		case ecdh.P256():
			h = crypto.SHA256
		case ecdh.P384():
			h = crypto.SHA384
		case ecdh.P521():
			h = crypto.SHA512
		case ecdh.X25519():
			h, originator, montgomery = crypto.SHA256, oidX25519, true
		default:
			return unsupported("recipient curve")
		}
		agree = func() ([]byte, []byte, error) {
			ephemeral, err := pub.Curve().GenerateKey(e.random)
			if err != nil {
				return nil, nil, err
			}
			secret, err := ephemeral.ECDH(pub)
			if err != nil {
				return nil, nil, errs.Wrap(errs.ErrFormat, "cms: the recipient key cannot be used", err)
			}
			return ephemeral.PublicKey().Bytes(), secret, nil
		}
	case *brainpool.PublicKey:
		switch pub.Curve().Size() {
		case 32:
			h = crypto.SHA256
		case 48:
			h = crypto.SHA384
		default:
			h = crypto.SHA512
		}
		agree = func() ([]byte, []byte, error) {
			ephemeral, err := brainpool.GenerateKey(pub.Curve(), e.random)
			if err != nil {
				return nil, nil, err
			}
			secret, err := ephemeral.ECDH(pub)
			if err != nil {
				return nil, nil, errs.Wrap(errs.ErrFormat, "cms: the recipient key cannot be used", err)
			}
			return ephemeral.PublicKey().Bytes(), secret, nil
		}
	case *x448.PublicKey:
		h, originator, montgomery = crypto.SHA512, oidX448, true
		agree = func() ([]byte, []byte, error) {
			ephemeral, err := x448.GenerateKey(e.random)
			if err != nil {
				return nil, nil, err
			}
			secret, err := ephemeral.ECDH(pub)
			if err != nil {
				return nil, nil, errs.Wrap(errs.ErrFormat, "cms: the recipient key cannot be used", err)
			}
			return ephemeral.PublicKey().Bytes(), secret, nil
		}
	default:
		return unsupported("recipient key type")
	}
	for _, s := range kdfSchemes {
		if s.hash == h && s.hkdf == montgomery {
			kdf = s.oid
			break
		}
	}
	if err := e.allow(hashAlgorithm(h)); err != nil {
		return err
	}
	w, ok := wrapFor(kekSize(key), false)
	if !ok {
		return unsupported("content key size")
	}
	// Outlook opens EC key agreement only with explicit NULL parameters on the
	// key wrap identifier, against RFC 3565 2.3.2; X25519 keeps to RFC 8418.
	// These octets are also what the derivation takes (RFC 5753 7.2).
	var id der.Builder
	id.Sequence(func(b *der.Builder) {
		b.OID(w.oid)
		if !montgomery {
			b.Null()
		}
	})
	wrapID, err := id.Bytes()
	if err != nil {
		return err
	}
	ephemeral, secret, err := agree()
	if err != nil {
		return err
	}
	defer clear(secret)
	info, err := sharedInfo(wrapID, nil, w.keyLen)
	if err != nil {
		return err
	}
	kek, err := deriveKEK(h, montgomery, secret, nil, info, w.keyLen)
	if err != nil {
		return err
	}
	defer clear(kek)
	encrypted, err := wrapAES(kek, key, false)
	if err != nil {
		return err
	}
	// KeyAgreeRecipientInfo [1], RFC 5652 6.2.2.
	b.Constructed(der.ClassContext, 1, func(b *der.Builder) {
		b.Int64(3)
		b.Explicit(0, func(b *der.Builder) {
			b.Constructed(der.ClassContext, 1, func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) { b.OID(originator) })
				b.BitString(ephemeral)
			})
		})
		b.Sequence(func(b *der.Builder) {
			b.OID(kdf)
			b.Raw(wrapID)
		})
		b.Sequence(func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				if r.SubjectKeyID {
					b.Constructed(der.ClassContext, 0, func(b *der.Builder) { b.OctetString(ski) })
				} else {
					issuerAndSerial(b)
				}
				b.OctetString(encrypted)
			})
		})
	})
	return nil
}

func (e *encryption) kekRecipient(b *der.Builder, r *Recipient, key []byte) error {
	w, ok := wrapFor(len(r.KEK), r.PaddedKeyWrap)
	if !ok {
		return errs.New(errs.ErrFormat, "cms: a KEK has 16, 24 or 32 bytes")
	}
	if len(r.KeyID) == 0 {
		return errs.New(errs.ErrFormat, "cms: a KEK recipient needs a KeyID")
	}
	encrypted, err := wrapAES(r.KEK, key, w.padded)
	if err != nil {
		return err
	}
	// KEKRecipientInfo [2], RFC 5652 6.2.3.
	b.Constructed(der.ClassContext, 2, func(b *der.Builder) {
		b.Int64(4)
		b.Sequence(func(b *der.Builder) { b.OctetString(r.KeyID) })
		b.Sequence(func(b *der.Builder) { b.OID(w.oid) })
		b.OctetString(encrypted)
	})
	return nil
}

// The fewest iterations written (RFC 8018 4.2).
const minPasswordIterations = 1000

func (e *encryption) passwordRecipient(b *der.Builder, r *Recipient, key []byte) error {
	iterations := r.Iterations
	if iterations == 0 {
		iterations = DefaultPasswordIterations
	}
	if iterations < minPasswordIterations {
		return errs.New(errs.ErrPolicy, "cms: too few PBKDF2 iterations")
	}
	if iterations > e.limits.MaxPBKDF2Iterations {
		return limited("PBKDF2 iteration")
	}
	size := kekSize(key)
	var wrapping contentCipher
	for _, c := range contentCiphers {
		if !c.aead && !c.isLegacy && c.keyLen == size {
			wrapping = c
		}
	}
	if wrapping.oid == nil {
		return unsupported("content key size")
	}
	salt, err := e.read(16)
	if err != nil {
		return err
	}
	iv, err := e.read(aes.BlockSize)
	if err != nil {
		return err
	}
	kek, err := pbkdf2.Key(crypto.SHA256.New, string(r.Password), salt, iterations, size)
	if err != nil {
		return errs.Wrap(errs.ErrUnsupported, "cms: PBKDF2 is not available", err)
	}
	defer clear(kek)
	block, err := aes.NewCipher(kek)
	if err != nil {
		return err
	}
	encrypted, err := wrapPassword(e.random, block, iv, key)
	if err != nil {
		return err
	}
	// PasswordRecipientInfo [3], RFC 5652 6.2.4, RFC 3211.
	b.Constructed(der.ClassContext, 3, func(b *der.Builder) {
		b.Int64(0)
		b.Constructed(der.ClassContext, 0, func(b *der.Builder) {
			b.OID(oidPBKDF2)
			b.Sequence(func(b *der.Builder) {
				b.OctetString(salt)
				b.Int64(int64(iterations))
				b.Sequence(func(b *der.Builder) {
					b.OID(prfOIDs[2].oid) // HMAC-SHA-256
					b.Null()
				})
			})
		})
		b.Sequence(func(b *der.Builder) {
			b.OID(oidPWRIKEK)
			b.Sequence(func(b *der.Builder) {
				b.OID(wrapping.oid)
				b.OctetString(iv)
			})
		})
		b.OctetString(encrypted)
	})
	return nil
}

// encryptContent encrypts content to dst and returns the tag of an
// authenticating cipher.
func (e *encryption) encryptContent(dst io.Writer, content io.Reader) (tag []byte, err error) {
	if e.cipher.isCCM() {
		return e.sealCCM(dst, content)
	}
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return nil, err
	}
	var mode cipher.BlockMode
	var sealer *gcm.Message
	if e.cipher.aead {
		if sealer, err = gcm.New(block, e.iv); err != nil {
			return nil, err
		}
	} else {
		mode = cipher.NewCBCEncrypter(block, e.iv)
	}
	buf := make([]byte, chunkSize+aes.BlockSize)
	for last := false; !last; {
		n, err := io.ReadFull(content, buf[:chunkSize])
		switch {
		case err == io.EOF || err == io.ErrUnexpectedEOF:
			last = true
		case err != nil:
			return nil, err
		}
		if mode != nil {
			if last {
				// RFC 5652 6.3.
				pad := aes.BlockSize - n%aes.BlockSize
				for range pad {
					buf[n] = byte(pad)
					n++
				}
			}
			mode.CryptBlocks(buf[:n], buf[:n])
		} else {
			if err := sealer.XOR(buf[:n], buf[:n]); err != nil {
				return nil, err
			}
			if err := sealer.Absorb(buf[:n]); err != nil {
				return nil, err
			}
		}
		if n > 0 {
			if _, err := dst.Write(buf[:n]); err != nil {
				return nil, err
			}
		}
	}
	if sealer == nil {
		return nil, nil
	}
	full, err := sealer.Tag(e.authDER)
	if err != nil {
		return nil, err
	}
	return full[:], nil
}

func (e *encryption) outerType() asn1.ObjectIdentifier {
	switch {
	case e.recipients == nil:
		return OIDEncryptedData
	case e.cipher.aead:
		return OIDAuthEnvelopedData
	}
	return OIDEnvelopedData
}

// head writes what precedes EncryptedContentInfo.
func (e *encryption) head(b *der.Builder) {
	if e.cipher.aead {
		b.Int64(0) // RFC 5083 2.1
	} else {
		b.Int64(int64(e.version))
	}
	if e.recipients != nil {
		b.Set(func(b *der.Builder) {
			for _, r := range e.recipients {
				b.Raw(r)
			}
		})
	}
}

// algorithm writes the content type and the content encryption algorithm.
func (e *encryption) algorithm(b *der.Builder) {
	b.OID(e.contentType)
	b.Sequence(func(b *der.Builder) {
		b.OID(e.cipher.oid)
		if e.cipher.aead {
			b.Sequence(func(b *der.Builder) {
				b.OctetString(e.iv)
				b.Int64(16) // RFC 5084 3.2, the default being 12
			})
		} else {
			b.OctetString(e.iv)
		}
	})
}

// tail writes what follows EncryptedContentInfo.
func (e *encryption) tail(b *der.Builder, tag []byte) {
	attributes := func(number uint32) {
		if len(e.other) > 0 {
			b.SetOf(der.ClassContext, number, func(b *der.Builder) {
				for _, a := range e.other {
					attributeSet(b, a)
				}
			})
		}
	}
	if tag == nil {
		attributes(1)
		return
	}
	if e.authDER != nil {
		// authAttrs [1] IMPLICIT: the SET OF under another tag.
		set := bytes.Clone(e.authDER)
		set[0] = 0xa1
		b.Raw(set)
	}
	b.OctetString(tag)
	attributes(2)
}

func writeBuilt(w io.Writer, f func(*der.Builder)) error {
	var b der.Builder
	f(&b)
	encoded, err := b.Bytes()
	if err == nil {
		_, err = w.Write(encoded)
	}
	return err
}

// stream writes a message as BER with the content in segments.
func (e *encryption) stream(w io.Writer, content io.Reader) error {
	// A content type that cannot be encoded fails here, with nothing written.
	var check der.Builder
	e.algorithm(&check)
	e.tail(&check, nil)
	if _, err := check.Bytes(); err != nil {
		return err
	}
	out := der.NewWriter(w)
	sequence := func() error { return out.Open(der.ClassUniversal, der.TagSequence) }
	if err := sequence(); err != nil { // ContentInfo
		return err
	}
	if err := writeBuilt(out, func(b *der.Builder) { b.OID(e.outerType()) }); err != nil {
		return err
	}
	if err := out.Open(der.ClassContext, 0); err != nil {
		return err
	}
	if err := sequence(); err != nil { // the content type
		return err
	}
	if err := writeBuilt(out, e.head); err != nil {
		return err
	}
	if err := sequence(); err != nil { // EncryptedContentInfo
		return err
	}
	if err := writeBuilt(out, e.algorithm); err != nil {
		return err
	}
	octets, err := out.OctetString(der.ClassContext, 0, chunkSize)
	if err != nil {
		return err
	}
	tag, err := e.encryptContent(octets, content)
	if err != nil {
		return err
	}
	if err := octets.Close(); err != nil {
		return err
	}
	if err := out.Close(); err != nil { // EncryptedContentInfo
		return err
	}
	if err := writeBuilt(out, func(b *der.Builder) { e.tail(b, tag) }); err != nil {
		return err
	}
	for range 3 {
		if err := out.Close(); err != nil {
			return err
		}
	}
	return nil
}

// whole returns the message in DER. The length of every element is known
// before the content is encrypted, so the message is allocated once, at its
// size, and the content is encrypted into it.
func (e *encryption) whole(content []byte) ([]byte, error) {
	encryptedLen := len(content)
	var placeholder []byte // of the length of the tag
	if e.cipher.aead {
		placeholder = make([]byte, 16)
	} else {
		encryptedLen += aes.BlockSize - encryptedLen%aes.BlockSize // RFC 5652 6.3
	}
	var outerType, head, algorithm, tail der.Builder
	outerType.OID(e.outerType())
	e.head(&head)
	e.algorithm(&algorithm)
	e.tail(&tail, placeholder)
	var parts [4][]byte
	for i, b := range []*der.Builder{&outerType, &head, &algorithm, &tail} {
		var err error
		if parts[i], err = b.Bytes(); err != nil {
			return nil, err
		}
	}
	// size is that of an element with a tag number under 31.
	size := func(length int) int {
		var header [16]byte
		return len(der.AppendHeader(header[:0], der.ClassUniversal, der.TagSequence, true, length)) + length
	}
	infoLen := len(parts[2]) + size(encryptedLen)            // EncryptedContentInfo
	bodyLen := len(parts[1]) + size(infoLen) + len(parts[3]) // the content type
	outerLen := len(parts[0]) + size(size(bodyLen))          // ContentInfo
	out := &appender{make([]byte, 0, size(outerLen))}

	sequence := func(length int) {
		out.b = der.AppendHeader(out.b, der.ClassUniversal, der.TagSequence, true, length)
	}
	sequence(outerLen)
	out.b = append(out.b, parts[0]...)
	out.b = der.AppendHeader(out.b, der.ClassContext, 0, true, size(bodyLen))
	sequence(bodyLen)
	out.b = append(out.b, parts[1]...)
	sequence(infoLen)
	out.b = append(out.b, parts[2]...)
	out.b = der.AppendHeader(out.b, der.ClassContext, 0, false, encryptedLen)
	tag, err := e.encryptContent(out, bytes.NewReader(content))
	if err != nil {
		return nil, err
	}
	var b der.Builder
	e.tail(&b, tag)
	after, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	return append(out.b, after...), nil
}

// appender is a writer onto the end of a slice.
type appender struct{ b []byte }

func (a *appender) Write(p []byte) (int, error) {
	a.b = append(a.b, p...)
	return len(p), nil
}

// Encrypt encrypts content to every recipient and writes an AuthEnvelopedData
// or, with an AES-CBC cipher, an EnvelopedData to w, with indefinite lengths
// (BER). The content is not held in memory, except with AES-CCM. A content key and a nonce or
// initialization vector are made for each message.
//
// Nothing is written when a recipient, an option or the policy is at fault. An
// error from content or w can come after writing has started: what was written
// is then an unfinished message that no reader accepts.
func Encrypt(w io.Writer, content io.Reader, to []Recipient, opts *EncryptOptions) error {
	e, err := newEncryption(to, opts)
	if err != nil {
		return err
	}
	defer clear(e.key)
	return e.stream(w, content)
}

// EncryptBytes encrypts content and returns a DER message. See [Encrypt].
func EncryptBytes(content []byte, to []Recipient, opts *EncryptOptions) ([]byte, error) {
	e, err := newEncryption(to, opts)
	if err != nil {
		return nil, err
	}
	defer clear(e.key)
	return e.whole(content)
}
