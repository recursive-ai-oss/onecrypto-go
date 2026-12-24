package cms

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"slices"
	"sync"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/gcm"
	"recursiveai.org/go/onecrypto/internal/keyapi"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// RecipientKey is something a caller can decrypt with. Set Key, KEK or
// Password.
type RecipientKey struct {
	// Certificate of the key. It selects the matching recipient, by issuer and
	// serial number or by subject key identifier: the certificate's own, or one
	// computed from its public key as RFC 5280 4.2.1.2 or RFC 7093 2 describe.
	// Without it, Key is used only when the message has exactly one recipient
	// of its kind, except that an RSA Key also takes the first recipient
	// that names a subject key identifier computed from its public key. For a
	// message with several recipients that could be an RSA Key's, set
	// Certificate or RecipientIndex, or see
	// DecryptOptions.TryEveryPKCS1v15Recipient.
	Certificate *x509.Certificate
	// PKIXCertificate is Certificate in the form that also holds keys
	// crypto/x509 cannot. Setting both gives an error matching
	// onecrypto.ErrFormat.
	PKIXCertificate *pkix.Certificate
	// Key is an RSA crypto.Decrypter (an *rsa.PrivateKey or a key held
	// elsewhere), an *ecdh.PrivateKey or *ecdsa.PrivateKey, a private key of
	// the x448 or brainpool package, an ML-KEM or composite ML-KEM
	// decapsulation key, or a onecrypto.KeyAgreer for a key of one of these
	// kinds held elsewhere.
	//
	// For PKCS #1 v1.5 key transport, a Decrypter that is not an
	// *rsa.PrivateKey is called with rsa.PKCS1v15DecryptOptions giving the
	// length of the content key. It must honour that length as *rsa.PrivateKey
	// does, returning random bytes and no error when the padding is wrong. With
	// CBC content those bytes must also be the same each time for the same
	// input, derived from a secret: fresh random ones show the padding to
	// whoever sends a message twice. This applies to a type that wraps or
	// embeds an *rsa.PrivateKey too: passing the call on to it returns random
	// bytes that differ each time, so such a type must not return them; return
	// an error for bad padding instead, or pass the *rsa.PrivateKey itself.
	//
	// An error of the Decrypter or KeyAgreer is passed on only when it matches
	// onecrypto.ErrKeyUnavailable. After any other, a stand-in key derived from
	// StandInSecret is used. A decrypter that returns random bytes of its
	// own, or whose timing depends on the padding, is a padding oracle that
	// this package cannot close; DecryptOptions.RefusePKCS1v15, or leaving
	// AllowUnauthenticated unset, does.
	Key crypto.PrivateKey
	// StandInSecret is for an RSA key held elsewhere (a Decrypter that is not an
	// *rsa.PrivateKey) whose Decrypt returns an error on bad padding. It keys
	// the content key used in place of one that could not be decrypted. Give at
	// least 16 random octets, kept secret and the same in every process and
	// after every restart that uses the key.
	//
	// Without it the stand-in lasts only as long as the process. A sender who
	// can have one CBC message decrypted by two processes, or before and after
	// a restart, and learns whether each attempt failed, then learns whether
	// its padding was right, which is Bleichenbacher's padding oracle. It is
	// ignored for an *rsa.PrivateKey, which has a secret of its own. A key that
	// makes its own stand-in and returns no error, as those of package hwkeys do,
	// takes the secret in its own options and not from here.
	StandInSecret []byte `json:"-"`
	// KEK is a key-encryption key, named by KeyID. Without KeyID it is tried
	// on every KEK recipient.
	KEK   []byte `json:"-"`
	KeyID []byte
	// Password opens a password recipient.
	Password []byte `json:"-"`
	// RecipientIndex, when set, is the position, from 0, of the only recipient
	// this key may open, among the Recipients that [ParseEnvelopedData] or
	// [ParseAuthEnvelopedData] return. That is the order of the message, not the
	// order in which recipients were given to [Encrypt]: DER sorts them
	// (X.690 11.6). A Certificate given with it must still match. A position that the message
	// lacks, or that the key cannot open, is like a message with no recipient
	// for the key. A negative one is an error matching onecrypto.ErrFormat.
	RecipientIndex *int
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (RecipientKey) String() string { return "cms.RecipientKey" }

// GoString does the same for %#v.
func (v RecipientKey) GoString() string { return v.String() }

// DecryptOptions controls decryption. A nil *DecryptOptions is the zero value.
type DecryptOptions struct {
	// AllowLegacyCiphers allows reading Triple DES and RC2, as content ciphers
	// and as key-wrapping ciphers.
	AllowLegacyCiphers bool
	// AllowUnauthenticated allows reading CBC content, which cannot show that
	// it was not altered and is what most S/MIME mail and every EncryptedData
	// use. DecryptResult.Authenticated is false for it. Without this option it
	// is refused, before any key is used, with an error matching
	// onecrypto.ErrPolicy. Read the padding oracle warning at [Decrypt] before
	// setting it.
	AllowUnauthenticated bool
	// RefusePKCS1v15 refuses RSA PKCS #1 v1.5 key transport, the padding of
	// Bleichenbacher's attack, whatever Policy says of it.
	RefusePKCS1v15 bool
	// TryEveryPKCS1v15Recipient is UNSAFE. It handles a message with several
	// RSA PKCS #1 v1.5 recipients that could be the key's, read without its
	// Certificate, a matching subject key identifier or RecipientIndex: each is
	// decrypted in turn and the first whose padding comes out is used.
	//
	// This gives up the protection against Bleichenbacher's attack. Whoever can
	// send messages to be opened with the key and see whether they open can
	// decrypt anything encrypted to it, other people's messages included, and
	// can forge signatures with it (RFC 3218 2.3). Never set it on a server, a
	// gateway or anything that opens mail unattended, including a client that
	// answers or fetches on its own. A key held elsewhere that returns random
	// bytes instead of an error for a block it cannot open makes the first such
	// recipient win.
	TryEveryPKCS1v15Recipient bool
	// ReleaseUnverified makes [Decrypt] write GCM content as it is decrypted,
	// in constant memory and without a size limit, BEFORE the tag has been
	// checked. Everything written is UNVERIFIED, and may be chosen by an
	// attacker, until Decrypt returns a nil error: on any error, discard it,
	// and act on none of it before then. [DecryptBytes] is not affected: it
	// never returns content that failed.
	ReleaseUnverified bool
	// Time is the instant at which algorithms are judged. Zero means now.
	Time time.Time
	// Policy judges algorithms and keys and sets the limits. Nil means
	// policy.Standard, which reads RSA PKCS #1 v1.5 key transport and reports
	// it in the result's Warnings. policy.Strict, policy.CNSA2 and a FIPS
	// policy refuse it (policy.RSAPKCS1v15Encryption).
	Policy *policy.Policy
}

// DecryptResult describes what was decrypted.
type DecryptResult struct {
	ContentType asn1.ObjectIdentifier
	Cipher      policy.Algorithm
	// Authenticated is true when an authentication tag covered the content.
	// When false (CBC), anyone who could modify the message could have changed
	// the plaintext. A tag shows that the content is what the sender of the
	// content key encrypted, not who that was.
	Authenticated bool
	// Key is the index of the RecipientKey that opened the message.
	Key                   int
	Warnings              []policy.Decision
	AuthAttributes        []Attribute
	UnprotectedAttributes []Attribute
}

// Decrypt reads an EnvelopedData or AuthEnvelopedData from msg and writes the
// plaintext to w.
//
// CBC content is read only with DecryptOptions.AllowUnauthenticated. It is
// streamed, so what has been written to w is UNVERIFIED until
// Decrypt returns a nil error: on any error, discard it. Its padding, the only
// check it has, comes last, and even success does not show it was not altered
// (see DecryptResult.Authenticated). CCM content is held in memory, up to
// MaxContentSize, and nothing is written before its tag has been checked. GCM
// content is held in memory, up to
// MaxContentSize, and nothing is written before the tag has been checked,
// unless DecryptOptions.ReleaseUnverified is set.
//
// A message without a recipient for any of the keys gives an error matching
// onecrypto.ErrWrongKey. Once a recipient matched, a wrong key or password,
// bad padding and altered data give one and the same error,
// onecrypto.ErrDecryption, which matches both onecrypto.ErrWrongKey and
// onecrypto.ErrTampered. With PKCS #1 v1.5 key transport and CBC content, a
// damaged message can also, now and then, decrypt to noise without an error,
// and does so the same way each time.
//
// With CBC content, letting whoever sent a message learn whether this call
// failed, or see what it returned, lets them decrypt other CBC data under the
// same content key byte by byte (the padding oracle of Vaudenay, and EFAIL).
// Leave DecryptOptions.AllowUnauthenticated unset where that cannot be ruled
// out.
//
// The content of an AuthEnvelopedData is authenticated only as a whole: its
// content type is covered by the tag when it is not id-data, and a message that
// says otherwise is refused (RFC 5083 2.1). The tag length is not covered, so a
// tag can be shortened to 12 octets (RFC 5084), and nothing stops the
// recipients of a GCM message from being moved to a CBC one under the same
// content key, which is refused unless AllowUnauthenticated is set.
func Decrypt(w io.Writer, msg io.Reader, keys []RecipientKey, opts *DecryptOptions) (*DecryptResult, error) {
	d := newDecryption(opts)
	d.release = d.opts.ReleaseUnverified
	return d.enveloped(w, msg, keys)
}

// DecryptBytes decrypts a whole message and returns the plaintext only when
// the error is nil. The content is limited to MaxContentSize. CBC plaintext,
// read only with DecryptOptions.AllowUnauthenticated, is returned
// unauthenticated; check DecryptResult.Authenticated. See [Decrypt].
func DecryptBytes(msg []byte, keys []RecipientKey, opts *DecryptOptions) ([]byte, *DecryptResult, error) {
	d := newDecryption(opts)
	d.capped = true
	var out bytes.Buffer
	res, err := d.enveloped(&out, bytes.NewReader(msg), keys)
	if err != nil {
		clear(out.Bytes())
		return nil, nil, err
	}
	return out.Bytes(), res, nil
}

// decryption is the state of one call.
type decryption struct {
	opts   DecryptOptions
	policy *policy.Policy
	limits policy.Limits
	// capped limits the content to MaxContentSize whatever the cipher; release
	// writes GCM content before its tag is checked.
	capped, release bool
	// anyLength accepts a key of another length than asked: a MAC key may have
	// any (RFC 5652 9).
	anyLength bool
	warnings  []policy.Decision
}

func newDecryption(opts *DecryptOptions) *decryption {
	d := &decryption{}
	if opts != nil {
		d.opts = *opts
	}
	d.policy = d.opts.Policy
	if d.policy == nil {
		d.policy = stdpolicy.Get()
	}
	d.limits = d.policy.Limits.WithDefaults()
	return d
}

func (d *decryption) judge(decision policy.Decision) error {
	if decision.Verdict == policy.Flagged && !slices.Contains(d.warnings, decision) {
		d.warnings = append(d.warnings, decision)
	}
	return decision.Err()
}

func (d *decryption) allow(a policy.Algorithm) error {
	return d.judge(d.policy.Check(a, policy.UseDecrypt, d.opts.Time))
}

func (d *decryption) allowLegacy(a policy.Algorithm) error {
	if !d.opts.AllowLegacyCiphers {
		return errs.New(errs.ErrPolicy, "cms: "+string(a)+" is read only with DecryptOptions.AllowLegacyCiphers")
	}
	return d.allow(a)
}

// cipher parses and judges a content-encryption algorithm.
func (d *decryption) cipher(a pkix.AlgorithmIdentifier) (contentAlgorithm, error) {
	c, err := parseContentAlgorithm(a)
	if err != nil {
		return c, err
	}
	if c.isLegacy {
		err = d.allowLegacy(c.name)
	} else {
		err = d.allow(c.name)
	}
	if err == nil && !c.aead && !d.opts.AllowUnauthenticated {
		err = errs.New(errs.ErrPolicy, "cms: unauthenticated content (CBC) is refused: set DecryptOptions.AllowUnauthenticated to read it")
	}
	return c, err
}

func (d *decryption) enveloped(w io.Writer, msg io.Reader, keys []RecipientKey) (*DecryptResult, error) {
	if w == nil {
		w = io.Discard
	}
	r, err := openEnvelope(msg, d.limits, OIDEnvelopedData, OIDAuthEnvelopedData)
	if err != nil {
		return nil, err
	}
	c, err := d.cipher(r.algorithm)
	if err != nil {
		return nil, err
	}
	switch auth := r.outer.Equal(OIDAuthEnvelopedData); {
	case auth && !c.aead:
		return nil, malformed("AuthEnvelopedData: the cipher does not authenticate")
	case !auth && c.aead:
		return nil, unsupported("an authenticating cipher in EnvelopedData")
	}
	if r.content == nil {
		return nil, malformed("message: no encrypted content")
	}
	m, err := match(r.recipients, keys, d.opts.TryEveryPKCS1v15Recipient)
	if err != nil {
		return nil, err
	}
	cek, good, err := d.contentKey(m, c.keyLen)
	if err != nil {
		return nil, err
	}
	defer clear(cek)
	switch {
	case c.isCCM():
		err = d.openCCM(w, r, c, cek, good)
	case c.aead:
		err = d.openGCM(w, r, c, cek, good)
	default:
		err = d.openCBC(w, r, c, cek, good)
	}
	if err != nil {
		return nil, err
	}
	return &DecryptResult{
		ContentType: r.contentType, Cipher: c.name, Authenticated: c.aead, Key: m.index, Warnings: d.warnings,
		AuthAttributes: r.authAttributes, UnprotectedAttributes: r.otherAttributes,
	}, nil
}

// matched is the recipient entries one key may open.
type matched struct {
	index int
	key   *RecipientKey
	kind  RecipientType
	// entries has more than one element only for passwords, which name no
	// recipient, and KEKs, whose identifiers need not be unique.
	entries []*RecipientInfo
	// others are further RSA PKCS #1 v1.5 recipients to try when
	// DecryptOptions.TryEveryPKCS1v15Recipient is set.
	others []*RecipientInfo
	// entry is the encrypted key within a key agreement recipient.
	entry     int
	decrypter crypto.Decrypter
	agreer    keyapi.KeyAgreer
}

// certificateID is what a recipient identifier can name.
type certificateID struct {
	issuer []byte
	serial *big.Int
	// ski is the certificate's own subject key identifier, and computed are
	// those a sender may have derived from the key instead.
	ski      []byte
	computed [][]byte
}

// keyIdentifiers returns the subject key identifiers that can be computed from
// an encoded SubjectPublicKeyInfo.
func keyIdentifiers(spki []byte) [][]byte {
	var info struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	if rest, err := asn1.Unmarshal(spki, &info); err != nil || len(rest) != 0 {
		return nil
	}
	bits := info.PublicKey.Bytes
	// RFC 5280 4.2.1.2: the SHA-1 of the key bits, or the type 0100 and the
	// last 60 bits of it.
	one := sha1.Sum(bits)
	short := slices.Clone(one[len(one)-8:])
	short[0] = 0x40 | short[0]&0x0f
	// RFC 7093 2: the first 160 bits of a SHA-2 hash of the key bits, or a
	// hash of the whole SubjectPublicKeyInfo.
	a, b, c := sha256.Sum256(bits), sha512.Sum384(bits), sha512.Sum512(bits)
	d, e, g := sha256.Sum256(spki), sha512.Sum384(spki), sha512.Sum512(spki)
	return [][]byte{one[:], short, a[:20], b[:20], c[:20], d[:], e[:], g[:]}
}

// identity returns what names the certificate of k, nil when it has none.
func (k *RecipientKey) identity() (*certificateID, error) {
	switch {
	case k.Certificate != nil && k.PKIXCertificate != nil:
		return nil, errBothForms
	case k.Certificate != nil:
		c := k.Certificate
		return &certificateID{c.RawIssuer, c.SerialNumber, c.SubjectKeyId, keyIdentifiers(c.RawSubjectPublicKeyInfo)}, nil
	case k.PKIXCertificate != nil:
		c, err := reparsed(k.PKIXCertificate)
		if err != nil {
			return nil, err
		}
		ski, _ := c.SubjectKeyID()
		return &certificateID{c.Issuer.Raw, c.SerialNumber, ski, keyIdentifiers(c.PublicKey.Raw)}, nil
	}
	return nil, nil
}

// match finds the first key that has a recipient. It looks only at public
// data.
func match(recipients []*RecipientInfo, keys []RecipientKey, tryEvery bool) (matched, error) {
	// A mistake in the call is reported whichever key would have matched.
	for i := range keys {
		if at := keys[i].RecipientIndex; at != nil && *at < 0 {
			return matched{}, malformed("call: negative RecipientIndex")
		}
	}
	for i := range keys {
		k := &keys[i]
		certificate, err := k.identity()
		if err != nil {
			return matched{}, err
		}
		var decrypter crypto.Decrypter
		var agreer keyapi.KeyAgreer
		if k.Key != nil {
			if dec, ok := k.Key.(crypto.Decrypter); ok {
				if _, isRSA := dec.Public().(*rsa.PublicKey); isRSA {
					decrypter = dec
				}
			}
			if a, err := keyapi.Agreer(k.Key); err == nil {
				agreer = a
			}
		}
		kem := agreer != nil && kemAlgorithm(agreer.Public()) != nil
		var found []matched
		var passwords, keks []*RecipientInfo
		offered := recipients
		if at := k.RecipientIndex; at != nil {
			offered = nil
			if *at < len(recipients) {
				offered = recipients[*at : *at+1]
			}
		}
		for _, ri := range offered {
			m := matched{index: i, key: k, kind: ri.Type, entries: []*RecipientInfo{ri}, decrypter: decrypter, agreer: agreer}
			switch ri.Type {
			case RecipientKeyTransport, RecipientKeyAgreement, RecipientKEM:
				if ri.Type == RecipientKeyTransport && decrypter == nil || ri.Type == RecipientKeyAgreement && (agreer == nil || kem) || ri.Type == RecipientKEM && !kem {
					continue
				}
				for j, id := range ri.IDs {
					if certificate == nil || names(id, certificate) {
						m.entry = j
						found = append(found, m)
					}
				}
			case RecipientKEK:
				if k.KEK != nil && (k.KeyID == nil || bytes.Equal(k.KeyID, ri.IDs[0].KeyID)) {
					keks = append(keks, ri)
				}
			case RecipientPassword:
				if k.Password != nil {
					passwords = append(passwords, ri)
				}
			}
		}
		if len(keks) > 0 {
			return matched{index: i, key: k, kind: RecipientKEK, entries: keks}, nil
		}
		if len(passwords) > 0 {
			return matched{index: i, key: k, kind: RecipientPassword, entries: passwords}, nil
		}
		if certificate == nil && decrypter != nil {
			// Recipients that name the key are all its own: the first is
			// taken, as with the certificate.
			if named := namedByKey(found, decrypter); len(named) > 0 {
				return named[0], nil
			}
		}
		// A certificate picks one; without, there must be only one to pick.
		if len(found) > 0 && (certificate != nil || len(found) == 1) {
			return found[0], nil
		}
		if tryEvery {
			found = slices.DeleteFunc(found, func(m matched) bool {
				return m.kind != RecipientKeyTransport || !m.entries[0].KeyEncryptionAlgorithm.Algorithm.Equal(oidRSAEncryption)
			})
			if len(found) > 0 {
				first := found[0]
				for _, m := range found[1:] {
					first.others = append(first.others, m.entries[0])
				}
				return first, nil
			}
		}
	}
	return matched{}, errs.New(errs.ErrWrongKey, "cms: no recipient for the keys given")
}

// namedByKey returns the key transport recipients that name a subject key
// identifier computed from the public key of d: they say which recipients are
// the key's without its certificate.
func namedByKey(found []matched, d crypto.Decrypter) (named []matched) {
	spki, err := x509.MarshalPKIXPublicKey(d.Public())
	if err != nil {
		return nil
	}
	id := &certificateID{computed: keyIdentifiers(spki)}
	for _, m := range found {
		if m.kind == RecipientKeyTransport && m.entries[0].IDs[0].Issuer == nil && names(m.entries[0].IDs[0], id) {
			named = append(named, m)
		}
	}
	return named
}

func names(id RecipientID, c *certificateID) bool {
	if id.Issuer != nil {
		return c.serial != nil && bytes.Equal(id.Issuer.Raw, c.issuer) && id.SerialNumber.Cmp(c.serial) == 0
	}
	if len(id.SubjectKeyID) == 0 {
		return false
	}
	same := func(other []byte) bool { return bytes.Equal(id.SubjectKeyID, other) }
	return same(c.ski) || slices.ContainsFunc(c.computed, same)
}

func random(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(rand.Reader, b)
	return b, err
}

// The lengths of a MAC key that are accepted.
const minMACKey, maxMACKey = 16, 128

// fits reports whether a recovered key of n bytes is one of keyLen.
func (d *decryption) fits(n, keyLen int) bool {
	return n == keyLen || d.anyLength && n >= minMACKey && n <= maxMACKey
}

// contentKey recovers the content key of keyLen bytes. An error is about what
// anyone can see in the message. When good is false the key could not be
// recovered, for whatever reason, and cek is random: the caller goes on to
// decrypt with it and fails at the end, so that every such failure looks and
// costs the same.
func (d *decryption) contentKey(m matched, keyLen int) (cek []byte, good bool, err error) {
	cek, err = random(keyLen)
	if err != nil {
		return nil, false, err
	}
	var got []byte
	ri := m.entries[0]
	switch m.kind {
	case RecipientKeyTransport:
		if m.others != nil {
			got, good, err = d.firstTransported(m, keyLen)
		} else {
			got, good, err = d.transported(m, ri, keyLen)
		}
	case RecipientKeyAgreement:
		got, good, err = d.agreed(m, ri, keyLen)
	case RecipientKEM:
		got, good, err = d.encapsulated(m, ri, keyLen)
	case RecipientKEK:
		for _, ri := range m.entries {
			var w keyWrap
			if w, err = d.wrapAlgorithm(ri.KeyEncryptionAlgorithm); err != nil {
				break
			}
			if got, good = d.unwrapKey(w, m.key.KEK, ri.EncryptedKeys[0], keyLen); good {
				break
			}
		}
	case RecipientPassword:
		got, good, err = d.fromPassword(m, keyLen)
	}
	if err != nil {
		return nil, false, err
	}
	if good {
		if len(got) != len(cek) {
			cek = make([]byte, len(got))
		}
		copy(cek, got)
		clear(got)
	}
	return cek, good, nil
}

func (d *decryption) wrapAlgorithm(a pkix.AlgorithmIdentifier) (keyWrap, error) {
	w, err := keyWrapByOID(a)
	if err == nil && w.triple {
		err = d.allowLegacy(policy.TripleDESCBC)
	}
	return w, err
}

// firstTransported tries the RSA PKCS #1 v1.5 recipients of m in turn and
// returns the key of the first whose padding comes out. It is the oracle that
// DecryptOptions.TryEveryPKCS1v15Recipient accepts. When none comes out the
// first stand-in key is used, so the call fails where a wrong key does.
func (d *decryption) firstTransported(m matched, keyLen int) ([]byte, bool, error) {
	var standIn []byte
	for _, ri := range append([]*RecipientInfo{m.entries[0]}, m.others...) {
		key, good, err := d.transported(m, ri, keyLen)
		if err != nil {
			return nil, false, err
		}
		if !good {
			continue
		}
		// A key other than the stand-in is one the block held.
		unopened, err := fallbackKey(m.decrypter, m.key.StandInSecret, ri.EncryptedKeys[0], keyLen)
		if err != nil {
			return nil, false, err
		}
		if subtle.ConstantTimeCompare(key, unopened) == 0 {
			return key, true, nil
		}
		if standIn == nil {
			standIn = key
		}
	}
	return standIn, standIn != nil, nil
}

func (d *decryption) transported(m matched, ri *RecipientInfo, keyLen int) ([]byte, bool, error) {
	if err := d.judge(d.policy.CheckKey(m.decrypter.Public(), policy.UseDecrypt, d.opts.Time)); err != nil {
		return nil, false, err
	}
	alg, encrypted := ri.KeyEncryptionAlgorithm, ri.EncryptedKeys[0]
	switch {
	case alg.Algorithm.Equal(oidRSAEncryption):
		if d.opts.RefusePKCS1v15 {
			return nil, false, errs.New(errs.ErrPolicy, "cms: PKCS #1 v1.5 key transport refused")
		}
		// The policy decides on the message's algorithm identifier alone,
		// before the private key is used, so a refusal tells nothing about
		// the padding.
		if err := d.allow(policy.RSAPKCS1v15Encryption); err != nil {
			return nil, false, err
		}
		pub, ok := m.decrypter.Public().(*rsa.PublicKey)
		if !ok || pub.N == nil {
			return nil, false, unsupported("key transport key")
		}
		// RFC 8017 7.2.2: the ciphertext is as long as the modulus. A shorter one
		// with the same value would get another stand-in than the full one but the
		// same key when the padding is right, so it is refused on its public form
		// before either is derived.
		if len(encrypted) != pub.Size() || bytes.Compare(encrypted, pub.N.FillBytes(make([]byte, pub.Size()))) >= 0 {
			return nil, false, nil
		}
		_, local := m.decrypter.(*rsa.PrivateKey)
		if n := len(m.key.StandInSecret); !local && n != 0 && n < minStandInSecret {
			return nil, false, malformed("call: StandInSecret is shorter than 16 octets")
		}
		// RFC 3218 2.3.2: a key stands in when the padding is wrong, so that the
		// failure shows only where any wrong key would.
		key, err := fallbackKey(m.decrypter, m.key.StandInSecret, encrypted, keyLen)
		if err != nil {
			return nil, false, err
		}
		if k, ok := m.decrypter.(*rsa.PrivateKey); ok {
			err = rsa.DecryptPKCS1v15SessionKey(rand.Reader, k, encrypted, key)
			return key, err == nil, nil
		}
		out, err := m.decrypter.Decrypt(rand.Reader, encrypted, &rsa.PKCS1v15DecryptOptions{SessionKeyLen: keyLen})
		if err := unavailable(err); err != nil {
			return nil, false, err
		}
		// A decrypter that reports bad padding instead of hiding it gets the same
		// stand-in, or CBC content would tell the two apart.
		if err == nil && len(out) == keyLen {
			subtle.ConstantTimeCopy(1, key, out)
		}
		return key, true, nil
	case alg.Algorithm.Equal(oidRSAESOAEP):
		options, err := oaepOptions(alg.Parameters)
		if err != nil {
			return nil, false, err
		}
		for _, h := range []crypto.Hash{options.Hash, options.MGFHash} {
			if err := d.allow(hashAlgorithm(h)); err != nil {
				return nil, false, err
			}
		}
		out, err := m.decrypter.Decrypt(rand.Reader, encrypted, options)
		if err := unavailable(err); err != nil {
			return nil, false, err
		}
		if err != nil || !d.fits(len(out), keyLen) {
			return nil, false, nil
		}
		return out, true, nil
	}
	return nil, false, unsupported("key transport algorithm " + alg.Algorithm.String())
}

// unavailable returns what to report when a key held elsewhere was never asked
// to work, and nil for every other outcome. Passing this one on is safe
// because whoever marked it says it happened before the ciphertext was sent and
// cannot depend on it, so a sender learns the same whatever they sent. Every
// other error, whatever its code, may be the key's answer to the ciphertext.
func unavailable(err error) error {
	if errors.Is(err, errs.ErrKeyUnavailable) {
		return fmt.Errorf("cms: the private key is not available: %w", err)
	}
	return nil
}

const minStandInSecret = 16

// processSecret keys the stand-in for private keys this package does not hold.
var processSecret = sync.OnceValues(func() ([]byte, error) { return random(sha256.Size) })

// fallbackKey is the content key used when a PKCS #1 v1.5 encrypted key cannot
// be opened. It is the same every time for one private key and one encrypted
// key: a random one would make a repeated message with CBC content behave
// differently exactly when the padding is wrong, which is the oracle of
// Bleichenbacher's attack. Nobody without the secret can tell it from a key that
// was encrypted. For a key held elsewhere the secret is the caller's, or else
// lasts as long as the process.
func fallbackKey(d crypto.Decrypter, supplied, encrypted []byte, keyLen int) ([]byte, error) {
	pub, ok := d.Public().(*rsa.PublicKey)
	if !ok || pub.N == nil {
		return nil, unsupported("key transport key")
	}
	var secret []byte
	if k, ok := d.(*rsa.PrivateKey); ok && k.D != nil {
		// Only the encoding of the exponent is used, no arithmetic on it.
		exponent := k.D.Bytes()
		sum := sha256.Sum256(exponent)
		clear(exponent)
		secret = sum[:]
	} else if len(supplied) != 0 {
		secret = supplied
	} else {
		var err error
		if secret, err = processSecret(); err != nil {
			return nil, err
		}
	}
	mac := hmac.New(sha256.New, secret)
	modulus := pub.N.Bytes()
	mac.Write(binary.BigEndian.AppendUint32(nil, uint32(len(modulus))))
	mac.Write(modulus)
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(pub.E)))
	mac.Write(encrypted)
	return hkdf.Expand(sha256.New, mac.Sum(nil), "cms PKCS #1 v1.5 stand-in key", keyLen)
}

// oaepOptions reads RSAES-OAEP-params (RFC 3560, RFC 8017 A.2.1), in which an
// absent field means SHA-1, MGF1 with SHA-1 and an empty label.
func oaepOptions(parameters []byte) (*rsa.OAEPOptions, error) {
	o := &rsa.OAEPOptions{Hash: crypto.SHA1, MGFHash: crypto.SHA1}
	if parameters == nil {
		return o, nil
	}
	bad := malformed("RSAES-OAEP parameters")
	e, err := der.Options{MaxDepth: 8, MaxElements: 16}.Decode(parameters)
	if err != nil {
		return nil, bad
	}
	f, err := universalSequence(e, 0, 3, "RSAES-OAEP parameters")
	if err != nil {
		return nil, bad
	}
	next := uint32(0)
	for _, field := range f {
		if field.Class != der.ClassContext || field.Tag < next || field.Tag > 2 {
			return nil, bad
		}
		next = field.Tag + 1
		inner, err := field.Explicit()
		if err != nil {
			return nil, bad
		}
		a, err := pkix.ParseAlgorithmIdentifier(inner)
		if err != nil {
			return nil, bad
		}
		switch field.Tag {
		case 0:
			h, ok := digestHash(a)
			if !ok {
				return nil, unsupported("RSAES-OAEP hash")
			}
			o.Hash = h
		case 1:
			if !a.Algorithm.Equal(oidMGF1) || a.Parameters == nil {
				return nil, unsupported("RSAES-OAEP mask generation function")
			}
			p, err := der.Options{MaxDepth: 8, MaxElements: 16}.Decode(a.Parameters)
			if err != nil {
				return nil, bad
			}
			inner, err := pkix.ParseAlgorithmIdentifier(p)
			if err != nil {
				return nil, bad
			}
			h, ok := digestHash(inner)
			if !ok {
				return nil, unsupported("RSAES-OAEP mask generation hash")
			}
			o.MGFHash = h
		case 2:
			if !a.Algorithm.Equal(oidPSpecified) || a.Parameters == nil {
				return nil, unsupported("RSAES-OAEP label source")
			}
			p, err := der.Options{MaxDepth: 8, MaxElements: 16}.Decode(a.Parameters)
			if err != nil {
				return nil, bad
			}
			if o.Label, err = octetsOf(p, "RSAES-OAEP label"); err != nil {
				return nil, bad
			}
		}
	}
	return o, nil
}

func (d *decryption) agreed(m matched, ri *RecipientInfo, keyLen int) ([]byte, bool, error) {
	if ri.originator == nil {
		return nil, false, unsupported("key agreement with a static originator key")
	}
	switch a := ri.originator.Algorithm; {
	case a.Equal(oidECPublicKey), a.Equal(oidX25519), a.Equal(oidX448):
	default:
		return nil, false, unsupported("originator key algorithm " + a.String())
	}
	alg := ri.KeyEncryptionAlgorithm
	for _, scheme := range kdfSchemes {
		if !scheme.oid.Equal(alg.Algorithm) {
			continue
		}
		if err := d.allow(hashAlgorithm(scheme.hash)); err != nil {
			return nil, false, err
		}
		// The parameters are the key wrap algorithm, whose received octets
		// also go into the derivation.
		if alg.Parameters == nil {
			return nil, false, malformed("key agreement parameters")
		}
		e, err := der.Options{MaxDepth: 8, MaxElements: 16}.Decode(alg.Parameters)
		if err != nil {
			return nil, false, malformed("key agreement parameters")
		}
		wrapID, err := pkix.ParseAlgorithmIdentifier(e)
		if err != nil {
			return nil, false, err
		}
		w, err := d.wrapAlgorithm(wrapID)
		if err != nil {
			return nil, false, err
		}
		if err := d.judge(d.policy.CheckKey(m.agreer.Public(), policy.UseDecrypt, d.opts.Time)); err != nil {
			return nil, false, err
		}
		// A point that does not fit the key, is off the curve or gives an
		// all-zero result fails like a wrong key.
		secret, err := m.agreer.SharedSecret(ri.originatorPoint)
		if err := unavailable(err); err != nil {
			return nil, false, err
		}
		good := err == nil
		if !good {
			if secret, err = random(32); err != nil {
				return nil, false, err
			}
		}
		defer clear(secret)
		info, err := sharedInfo(alg.Parameters, ri.ukm, w.keyLen)
		if err != nil {
			return nil, false, err
		}
		kek, err := deriveKEK(scheme.hash, scheme.hkdf, secret, ri.ukm, info, w.keyLen)
		if err != nil {
			return nil, false, err
		}
		defer clear(kek)
		cek, unwrapped := d.unwrapKey(w, kek, ri.EncryptedKeys[m.entry], keyLen)
		return cek, good && unwrapped, nil
	}
	return nil, false, unsupported("key agreement algorithm " + alg.Algorithm.String())
}

// sharedInfo encodes ECC-CMS-SharedInfo (RFC 5753 7.2). wrapAlgorithm is the
// encoded AlgorithmIdentifier exactly as the message carries it.
func sharedInfo(wrapAlgorithm, ukm []byte, keyLen int) ([]byte, error) {
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Raw(wrapAlgorithm)
		if ukm != nil {
			b.Explicit(0, func(b *der.Builder) { b.OctetString(ukm) })
		}
		b.Explicit(2, func(b *der.Builder) { b.OctetString(binary.BigEndian.AppendUint32(nil, uint32(keyLen*8))) })
	})
	return b.Bytes()
}

// deriveKEK is the ANSI X9.63 KDF (RFC 5753 7.1.4) or HKDF with the user
// keying material as salt (RFC 8418 2.2).
func deriveKEK(h crypto.Hash, useHKDF bool, secret, ukm, info []byte, n int) ([]byte, error) {
	if !h.Available() {
		return nil, unsupported("key derivation hash")
	}
	if useHKDF {
		return hkdf.Key(h.New, secret, ukm, string(info), n)
	}
	var out []byte
	for counter := uint32(1); len(out) < n; counter++ {
		state := h.New()
		state.Write(secret)
		state.Write(binary.BigEndian.AppendUint32(nil, counter))
		state.Write(info)
		out = state.Sum(out)
	}
	return out[:n], nil
}

// passwordRecipient is what one password entry asks for.
type passwordRecipient struct {
	salt       []byte
	iterations int
	prf        crypto.Hash
	cipher     contentAlgorithm
	wrapped    []byte
}

func (d *decryption) passwordRecipient(ri *RecipientInfo) (p passwordRecipient, err error) {
	alg := ri.KeyEncryptionAlgorithm
	if !alg.Algorithm.Equal(oidPWRIKEK) {
		return p, unsupported("password key encryption " + alg.Algorithm.String())
	}
	bad := malformed("password recipient")
	o := der.Options{MaxDepth: 8, MaxElements: 16}
	e, err := o.Decode(alg.Parameters)
	if err != nil {
		return p, bad
	}
	inner, err := pkix.ParseAlgorithmIdentifier(e)
	if err != nil {
		return p, err
	}
	if p.cipher, err = parseContentAlgorithm(inner); err != nil {
		return p, err
	}
	// This CBC wraps a key, under a check value and then under the content
	// cipher's own check: only a legacy cipher needs asking for.
	if p.cipher.isLegacy {
		if err := d.allowLegacy(p.cipher.name); err != nil {
			return p, err
		}
	}
	// The double encryption of RFC 3211 is defined for CBC.
	if p.cipher.aead || p.cipher.name == policy.RC2CBC {
		return p, unsupported("password key wrapping cipher")
	}
	if ri.derivation == nil || !ri.derivation.Algorithm.Equal(oidPBKDF2) {
		return p, unsupported("password key derivation")
	}
	// PBKDF2-params, RFC 8018 A.2.
	if e, err = o.Decode(ri.derivation.Parameters); err != nil {
		return p, bad
	}
	f, err := universalSequence(e, 2, 4, "PBKDF2 parameters")
	if err != nil {
		return p, err
	}
	if p.salt, err = octetsOf(f[0], "PBKDF2 salt"); err != nil {
		return p, err
	}
	n, err := f[1].Int64()
	if err != nil || !f[1].IsUniversal(der.TagInteger) || n < 1 {
		return p, bad
	}
	if n > int64(d.limits.MaxPBKDF2Iterations) {
		return p, limited("PBKDF2 iteration")
	}
	p.iterations = int(n)
	f = f[2:]
	if len(f) > 0 && f[0].IsUniversal(der.TagInteger) {
		if l, err := f[0].Int64(); err != nil || l != int64(p.cipher.keyLen) {
			return p, bad
		}
		f = f[1:]
	}
	p.prf = crypto.SHA1
	if len(f) > 0 {
		a, err := pkix.ParseAlgorithmIdentifier(f[0])
		if err != nil || !a.HasNullOrNoParameters() {
			return p, bad
		}
		p.prf = 0
		for _, k := range prfOIDs {
			if k.oid.Equal(a.Algorithm) {
				p.prf = k.hash
			}
		}
		if p.prf == 0 {
			return p, unsupported("PBKDF2 pseudorandom function")
		}
		f = f[1:]
	}
	if len(f) != 0 {
		return p, bad
	}
	p.wrapped = ri.EncryptedKeys[0]
	return p, nil
}

// fromPassword tries the password recipients in order. Their total work is
// checked before any of it is done.
func (d *decryption) fromPassword(m matched, keyLen int) ([]byte, bool, error) {
	all := make([]passwordRecipient, 0, len(m.entries))
	total := 0
	for _, ri := range m.entries {
		p, err := d.passwordRecipient(ri)
		if err != nil {
			return nil, false, err
		}
		if total += p.iterations; total > d.limits.MaxPBKDF2Iterations {
			return nil, false, limited("PBKDF2 iteration")
		}
		all = append(all, p)
	}
	for _, p := range all {
		kek, err := pbkdf2.Key(p.prf.New, string(m.key.Password), p.salt, p.iterations, p.cipher.keyLen)
		if err != nil {
			return nil, false, errs.Wrap(errs.ErrUnsupported, "cms: PBKDF2 is not available", err)
		}
		block, err := p.cipher.block(kek)
		clear(kek)
		if err != nil {
			return nil, false, err
		}
		if cek, ok := d.unwrapPassword(block, p.cipher.iv, p.wrapped, keyLen); ok {
			return cek, true, nil
		}
	}
	return nil, false, nil
}

const chunkSize = 64 << 10

// openCBC decrypts CBC content, holding back the last block for the padding.
func (d *decryption) openCBC(w io.Writer, r *envelopeReader, c contentAlgorithm, cek []byte, good bool) error {
	mode, err := c.cbcDecrypter(cek)
	if err != nil {
		return err
	}
	bs := mode.BlockSize()
	// The longest ciphertext of a content within the limit.
	most := min(d.limits.MaxContentSize/int64(bs), math.MaxInt64/int64(bs)-1)*int64(bs) + int64(bs)
	buf := make([]byte, chunkSize)
	have, total := 0, int64(0)
	for {
		n, err := io.ReadFull(r.content, buf[have:])
		have, total = have+n, total+int64(n)
		if d.capped && total > most {
			return limited("content size")
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return err
		}
		mode.CryptBlocks(buf[:have-bs], buf[:have-bs])
		if _, err := w.Write(buf[:have-bs]); err != nil {
			return err
		}
		have = copy(buf, buf[have-bs:have])
	}
	var last []byte
	whole := have - have%bs
	if whole > 0 {
		mode.CryptBlocks(buf[:whole], buf[:whole])
		if _, err := w.Write(buf[:whole-bs]); err != nil {
			return err
		}
		last = buf[whole-bs : whole]
	}
	if err := r.finish(); err != nil {
		return err
	}
	if last == nil || whole != have {
		return errs.ErrDecryption
	}
	keep, ok := unpad(last)
	if !good || !ok {
		return errs.ErrDecryption
	}
	_, err = w.Write(last[:keep])
	return err
}

// unpad checks the padding of RFC 5652 6.3 on the last block in constant time
// and returns how much of the block is content.
func unpad(last []byte) (int, bool) {
	bs := len(last)
	pad := int(last[bs-1])
	ok := subtle.ConstantTimeLessOrEq(1, pad) & subtle.ConstantTimeLessOrEq(pad, bs)
	for i, b := range last {
		inPad := subtle.ConstantTimeLessOrEq(bs-pad, i)
		ok &= 1 ^ inPad&(1^subtle.ConstantTimeByteEq(b, byte(pad)))
	}
	return subtle.ConstantTimeSelect(ok, bs-pad, 0), ok == 1
}

func (d *decryption) openGCM(w io.Writer, r *envelopeReader, c contentAlgorithm, cek []byte, good bool) error {
	block, err := aes.NewCipher(cek)
	if err != nil {
		return err
	}
	m, err := gcm.New(block, c.iv)
	if err != nil {
		return err
	}
	var held [][]byte
	var buf []byte
	total := int64(0)
	for {
		if buf == nil || !d.release {
			buf = make([]byte, chunkSize)
		}
		n, err := io.ReadFull(r.content, buf)
		total += int64(n)
		if (d.capped || !d.release) && total > d.limits.MaxContentSize {
			return limited("content size")
		}
		if n > 0 {
			if err := m.Absorb(buf[:n]); err != nil {
				return err
			}
			if d.release {
				if err := m.XOR(buf[:n], buf[:n]); err != nil {
					return err
				}
				if _, err := w.Write(buf[:n]); err != nil {
					return err
				}
			} else {
				held = append(held, buf[:n])
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if err := r.finish(); err != nil {
		return err
	}
	tag, err := m.Tag(r.authDER)
	if err != nil {
		return err
	}
	if len(r.mac) != c.tagLen || subtle.ConstantTimeCompare(tag[:c.tagLen], r.mac) != 1 || !good {
		return errs.ErrDecryption
	}
	if err := checkAuthenticated(r); err != nil {
		return err
	}
	for _, chunk := range held {
		if err := m.XOR(chunk, chunk); err != nil {
			return err
		}
		if _, err := w.Write(chunk); err != nil {
			return err
		}
	}
	return nil
}

// checkAuthenticated judges the attributes of content whose tag has checked.
func checkAuthenticated(r *envelopeReader) error {
	// RFC 5083 2.1: the eContentType is outside the tag, so a type other than
	// id-data must be repeated in the attributes.
	v, ok := attributeValues(r.authAttributes, OIDAttributeContentType)
	if ok && !isOID(v, r.contentType) || !ok && !r.contentType.Equal(OIDData) {
		return errs.ErrDecryption
	}
	if _, ok := attributeValues(r.authAttributes, OIDAttributeMessageDigest); ok {
		return malformed("AuthEnvelopedData: a message digest attribute")
	}
	return nil
}

// isOID reports whether the values of an attribute are the one identifier.
func isOID(values [][]byte, oid asn1.ObjectIdentifier) bool {
	if len(values) != 1 {
		return false
	}
	e, err := der.Options{DER: true}.Decode(values[0])
	if err != nil || !e.IsUniversal(der.TagOID) {
		return false
	}
	v, err := e.OID()
	return err == nil && v.Equal(oid)
}
