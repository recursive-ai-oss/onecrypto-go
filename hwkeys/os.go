// Keys that the operating system holds: the Windows certificate stores and CNG,
// and the macOS keychain.

package hwkeys

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"sync"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/sigcheck"
	"recursiveai.org/go/onecrypto/internal/standin"
)

// OSKeyOptions says where to look for a key of the operating system and what
// may happen while it is used; [OSCertificates] takes the same options. The
// zero value looks in the current user's personal store (Windows) or keychains
// (macOS) and allows no window: Windows is asked to show none, and on macOS the
// prompts of keychain files are turned off, but a smartcard reached through the
// system may still ask.
//
// A field that means nothing on the running system is an error, not ignored.
type OSKeyOptions struct {
	// AllowPrompt lets the system ask the user for a PIN, a password or
	// consent. Without it such a key fails with [ErrPromptRequired]. An
	// operation that waits for the user holds up other uses of the key, and on
	// macOS other keys of this package, until it is answered.
	AllowPrompt bool

	// LocalMachine looks in the computer's store or keys instead of the current
	// user's. Windows only.
	LocalMachine bool
	// Store is the name of the certificate store [FindOSKey] reads; "" means
	// "MY", the personal certificates. Windows only.
	Store string
	// Provider is the CNG key storage provider [OpenCNGKey] opens the key in;
	// "" means the Microsoft Software Key Storage Provider. Windows only.
	Provider string

	// Keychain is the absolute path of a keychain file. When it is set,
	// [FindOSKey] searches that file and no other keychain. macOS only.
	Keychain string

	// StandInSecret is what the stand-in for a badly padded PKCS #1 v1.5
	// session key is derived from: see [OSRSAKey.Decrypt]. It has at least 16
	// random octets, kept secret and the same in every process that uses the
	// key. When nil it comes from a raw RSA decryption with the key; a key that
	// does not decrypt without padding then does not decrypt a session key. It
	// is the one to set for these keys: cms.RecipientKey.StandInSecret does not
	// reach them.
	StandInSecret []byte `json:"-"`
}

// String names the type and none of the fields, one of which is secret.
func (o OSKeyOptions) String() string { return "hwkeys.OSKeyOptions" }

// GoString is String.
func (o OSKeyOptions) GoString() string { return o.String() }

// OSKey is a private key that the operating system holds: an [OSRSAKey] or an
// [OSECKey]. It is a crypto.Signer. The key never leaves the system.
//
// Close it when done. It is safe for concurrent use, one operation at a time.
type OSKey interface {
	crypto.Signer
	// Supports reports whether the key can sign with opts, as far as that can
	// be said without using it.
	Supports(opts crypto.SignerOpts) bool
	// Close releases what the system holds for the key. Afterwards every
	// operation fails. It can be called more than once.
	Close() error

	osBase() *osKey
}

type osPadding int

const (
	osPKCS1v15        osPadding = iota + 1 // RSA signature
	osPSS                                  // RSA signature
	osECDSA                                // ECDSA signature
	osRaw                                  // RSA decryption without padding
	osDecryptPKCS1v15                      // RSA decryption, padding removed by the system
	osOAEP                                 // RSA decryption
	osECDH                                 // key agreement
)

// osScheme names one operation of a key.
type osScheme struct {
	padding   osPadding
	hash, mgf crypto.Hash
	salt      int
}

// osBackend is a key as one operating system gives it. Its methods are called
// one at a time. Its errors are *Error; one of reason Algorithm means that the
// key or its provider refuses the kind of operation.
type osBackend interface {
	// supports reports whether the scheme can be tried.
	supports(s osScheme) bool
	// anySalt reports whether PSS takes salts of other lengths than the hash.
	anySalt() bool
	// sign signs a digest. An ECDSA signature is returned in DER.
	sign(s osScheme, digest []byte) ([]byte, error)
	decrypt(s osScheme, ciphertext []byte) ([]byte, error)
	// agree returns the ECDH x-coordinate with the peer's point, at the full
	// length of the field.
	agree(peer []byte) ([]byte, error)
	close()
}

type osKey struct {
	mu     sync.Mutex
	b      osBackend // nil once closed
	public crypto.PublicKey
	opts   OSKeyOptions
	// standIn is the secret of an RSA key's stand-ins, guarded by mu.
	standIn []byte
}

func (k *osKey) osBase() *osKey { return k }

// Public returns the public key: an *rsa.PublicKey or *ecdsa.PublicKey.
func (k *osKey) Public() crypto.PublicKey { return k.public }

// Close releases what the system holds for the key and wipes its secrets.
func (k *osKey) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.b != nil {
		k.b.close()
		k.b = nil
		clear(k.opts.StandInSecret)
		clear(k.standIn)
		k.standIn = nil
	}
	return nil
}

var errOSClosed = &Error{Reason: Closed, Err: errors.New("the key is closed")}

// use runs f on the open key, one caller at a time.
func (k *osKey) use(f func(osBackend) error) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.b == nil {
		return unattempted(errOSClosed)
	}
	return f(k.b)
}

func (k *osKey) supports(s osScheme) bool {
	ok := false
	_ = k.use(func(b osBackend) error { ok = b.supports(s); return nil })
	return ok
}

// checked releases sig only if it verifies under the public key.
func (k *osKey) checked(digest, sig []byte, opts crypto.SignerOpts) ([]byte, error) {
	if !sigcheck.Verify(k.public, digest, sig, opts) {
		return nil, errBadSignature
	}
	return sig, nil
}

// newOSKey wraps a backend as the key type that fits its public key. opts is
// not nil.
func newOSKey(public crypto.PublicKey, b osBackend, opts *OSKeyOptions) (OSKey, error) {
	settings := *opts
	settings.StandInSecret = bytes.Clone(opts.StandInSecret)
	switch p := public.(type) {
	case *rsa.PublicKey:
		if p.N == nil || (p.N.BitLen()+7)/8 < minModulus {
			b.close()
			return nil, errSmallModulus
		}
		k := &OSRSAKey{public: p}
		k.b, k.osKey.public, k.opts = b, public, settings
		return k, nil
	case *ecdsa.PublicKey:
		for _, c := range nistCurves {
			if c.curve == p.Curve {
				k := &OSECKey{public: p}
				k.b, k.osKey.public, k.opts = b, public, settings
				return k, nil
			}
		}
	}
	b.close()
	return nil, errOSKeyType
}

var errOSKeyType = fail(Algorithm, "only RSA and ECDSA or ECDH keys on P-256, P-384 and P-521 are used")

// FindOSKey returns the private key that the operating system holds for cert.
//
// On Windows the certificate, compared byte for byte, is looked up in a
// certificate store of the current user or the local machine, and its key is
// opened through CNG. The store is only read.
//
// On macOS the key matching the certificate is looked up in the user's
// keychains, or in the one file [OSKeyOptions.Keychain] names. Keys of the data
// protection keychain (iCloud, Secure Enclave) are not looked up. The calls
// used to open a keychain file and to suppress windows (SecKeychainOpen,
// SecKeychainGetStatus, SecKeychainGetUserInteractionAllowed and
// SecKeychainSetUserInteractionAllowed) are ones Apple marks as deprecated.
// Suppressing windows is a setting of the whole process: while an operation of
// this package runs without AllowPrompt, other keychain use in the program
// cannot show one either.
//
// Elsewhere, macOS on Intel included, the error matches
// onecrypto.ErrUnsupported. A store without the key gives [ErrKeyNotFound].
func FindOSKey(cert *x509.Certificate, opts *OSKeyOptions) (OSKey, error) {
	if cert == nil || len(cert.Raw) == 0 {
		return nil, fail(Argument, "a parsed certificate is needed")
	}
	if opts == nil {
		opts = &OSKeyOptions{}
	}
	if opts.Provider != "" {
		return nil, unsupportedOS("FindOSKey takes no provider: the certificate says where its key is")
	}
	if err := checkStandInSecret(opts.StandInSecret); err != nil {
		return nil, err
	}
	switch p := cert.PublicKey.(type) {
	case *rsa.PublicKey:
	case *ecdsa.PublicKey:
		known := false
		for _, c := range nistCurves {
			known = known || c.curve == p.Curve
		}
		if !known {
			return nil, errOSKeyType
		}
	default:
		return nil, errOSKeyType
	}
	return findOSKey(cert, opts)
}

// OSCertificates lists the certificates for which the operating system says it
// holds a private key, to pick one for [FindOSKey]. No key is opened and no
// window is shown. That a certificate is listed says nothing of trust, of its
// dates or of what its key may do, and FindOSKey can still refuse the key.
//
// On Windows it reads the store opts names, by default the current user's "MY".
// On macOS it lists the identities of the keychain file opts names, or else of
// the user's keychains. opts may be nil, and can be the one then given to
// FindOSKey: AllowPrompt and StandInSecret concern the use of a key and change
// nothing here. Provider is refused.
//
// A certificate that crypto/x509 cannot read is left out, a Brainpool one for
// example. A store with more entries, or more octets of certificates, than are
// read gives an error of reason [Limit]. Elsewhere the error matches
// onecrypto.ErrUnsupported.
func OSCertificates(opts *OSKeyOptions) ([]*x509.Certificate, error) {
	if opts == nil {
		opts = &OSKeyOptions{}
	}
	if opts.Provider != "" {
		return nil, unsupportedOS("OSCertificates takes no provider")
	}
	raw, err := osCertificates(opts)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for _, der := range raw {
		if c, err := x509.ParseCertificate(der); err == nil {
			out = append(out, c)
		}
	}
	return out, nil
}

// OpenCNGKey opens a key by its name in a Windows key storage provider, for
// keys that have no certificate in a store. A missing key gives
// [ErrKeyNotFound]; on other systems the error matches
// onecrypto.ErrUnsupported.
func OpenCNGKey(name string, opts *OSKeyOptions) (OSKey, error) {
	if name == "" {
		return nil, fail(Argument, "a key name is needed")
	}
	if opts == nil {
		opts = &OSKeyOptions{}
	}
	if opts.Store != "" {
		return nil, unsupportedOS("OpenCNGKey takes no certificate store")
	}
	if err := checkStandInSecret(opts.StandInSecret); err != nil {
		return nil, err
	}
	return openCNGKey(name, opts)
}

func unsupportedOS(detail string) error {
	return fail(Algorithm, detail)
}

// OSRSAKey is an RSA key of the operating system: a crypto.Signer and a
// crypto.Decrypter.
type OSRSAKey struct {
	osKey
	public *rsa.PublicKey

	// Guarded by mu and set by probe.
	probed, raw bool
}

// String names the key without anything of it.
func (k *OSRSAKey) String() string { return "hwkeys operating-system RSA private key" }

// GoString is String, so that the options are not printed.
func (k *OSRSAKey) GoString() string { return k.String() }

func (k *OSRSAKey) size() int { return (k.public.N.BitLen() + 7) / 8 }

func osHash(h crypto.Hash) bool {
	switch h {
	case crypto.SHA1, crypto.SHA256, crypto.SHA384, crypto.SHA512:
		return true
	}
	return false
}

// signScheme is called with mu held.
func (k *OSRSAKey) signScheme(b osBackend, opts crypto.SignerOpts) (osScheme, bool) {
	if opts == nil || !osHash(opts.HashFunc()) {
		return osScheme{}, false
	}
	s := osScheme{padding: osPKCS1v15, hash: opts.HashFunc()}
	if pss, ok := opts.(*rsa.PSSOptions); ok {
		// RFC 8017 9.1.1: the encoded message has one bit less than the
		// modulus.
		s.padding, s.salt = osPSS, pss.SaltLength
		most := (k.public.N.BitLen()+6)/8 - s.hash.Size() - 2
		switch s.salt {
		case rsa.PSSSaltLengthEqualsHash:
			s.salt = s.hash.Size()
		case rsa.PSSSaltLengthAuto:
			if s.salt = most; !b.anySalt() {
				s.salt = s.hash.Size()
			}
		}
		if s.salt < 0 || s.salt > most || !b.anySalt() && s.salt != s.hash.Size() {
			return osScheme{}, false
		}
	}
	return s, b.supports(s)
}

// Supports reports whether the key can sign with opts: PKCS #1 v1.5 or, with
// *rsa.PSSOptions, RSASSA-PSS, with SHA-1 or SHA-2. On macOS the salt of PSS is
// as long as the hash, also for rsa.PSSSaltLengthAuto.
func (k *OSRSAKey) Supports(opts crypto.SignerOpts) bool {
	ok := false
	_ = k.use(func(b osBackend) error { _, ok = k.signScheme(b, opts); return nil })
	return ok
}

// Sign signs a digest as *rsa.PrivateKey does: PKCS #1 v1.5, or RSASSA-PSS with
// *rsa.PSSOptions. The signature is verified with the public key before it is
// returned. random is not used: the system has its own.
func (k *OSRSAKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || !osHash(opts.HashFunc()) || len(digest) != opts.HashFunc().Size() {
		return nil, unsupported("RSA signatures take a SHA-1 or SHA-2 digest")
	}
	var sig []byte
	err := k.use(func(b osBackend) error {
		s, ok := k.signScheme(b, opts)
		if !ok {
			return unsupported("the key does not sign with these options")
		}
		var err error
		sig, err = b.sign(s, bytes.Clone(digest))
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(sig) != k.size() {
		return nil, errBadSignature
	}
	return k.checked(digest, sig, opts)
}

// SupportsDecryption reports whether the key can be asked to decrypt with opts.
// Whether the key's own rules allow it shows only when it is used.
func (k *OSRSAKey) SupportsDecryption(opts crypto.DecrypterOpts) bool {
	switch o := opts.(type) {
	case nil, *rsa.PKCS1v15DecryptOptions:
		sessionKey := 0
		if p, ok := o.(*rsa.PKCS1v15DecryptOptions); ok && p != nil {
			sessionKey = p.SessionKeyLen
		}
		if sessionKey < 0 || sessionKey > k.size()-11 {
			return false
		}
		ok := false
		_ = k.use(func(b osBackend) error {
			raw := b.supports(osScheme{padding: osRaw})
			if k.probed {
				raw = k.raw
			}
			if sessionKey > 0 && !raw && len(k.opts.StandInSecret) == 0 {
				return nil
			}
			ok = raw || b.supports(osScheme{padding: osDecryptPKCS1v15})
			return nil
		})
		return ok
	case *rsa.OAEPOptions:
		if o == nil || o.Label != nil {
			return false
		}
		s, ok := oaepScheme(o)
		return ok && k.supports(s)
	}
	return false
}

func oaepScheme(o *rsa.OAEPOptions) (osScheme, bool) {
	s := osScheme{padding: osOAEP, hash: o.Hash, mgf: o.MGFHash}
	if s.mgf == 0 {
		s.mgf = o.Hash
	}
	return s, osHash(s.hash) && osHash(s.mgf)
}

var errNoOSStandIn = errs.Tag(errs.New(errs.ErrPolicy,
	"hwkeys: this key gives no repeatable secret for a PKCS #1 v1.5 stand-in: set OSKeyOptions.StandInSecret "+
		"to 32 random bytes that you store and reuse, and open the key again"), ErrStandInSecretRequired)

// probe runs, before the first ciphertext is sent, a private operation on a
// fixed value. It tells whether the key decrypts without padding, and then
// gives the secret for stand-ins unless one is configured. It also brings out a
// key that needs a window while that can still be reported. It is called with
// mu held.
func (k *OSRSAKey) probe(b osBackend) error {
	if k.probed {
		return nil
	}
	fixed := sha256.Sum256([]byte("onecrypto stand-in secret for keys of an operating system"))
	var secret []byte
	raw, done := false, true
	if s := (osScheme{padding: osRaw}); b.supports(s) {
		block := make([]byte, k.size())
		copy(block[len(block)-len(fixed):], fixed[:])
		value, err := b.decrypt(s, block)
		raw = err == nil && len(value) > 0
		if raw {
			sum := sha256.Sum256(value)
			secret = sum[:]
		}
		clear(value)
		if err != nil && !osRefused(err) {
			return err
		}
	}
	if s := (osScheme{padding: osPKCS1v15, hash: crypto.SHA256}); !raw && b.supports(s) {
		// Only for the window: others may be able to ask the key for this
		// signature, so nothing is derived from it.
		sig, err := b.sign(s, fixed[:])
		clear(sig)
		if needsUser(err) {
			return err
		}
		// After another failure the next decryption tries again, since this
		// one may not have got as far as the window.
		done = err == nil || osRefused(err)
	}
	if len(k.opts.StandInSecret) != 0 {
		// A copy, so that Close can wipe both.
		secret = bytes.Clone(k.opts.StandInSecret)
	}
	k.probed, k.raw, k.standIn = done, raw, secret
	return nil
}

// needsUser reports whether the key asks for a PIN, a password or consent, or
// has locked its PIN.
func needsUser(err error) bool {
	e, ok := err.(*Error)
	return ok && (e.Reason == BadPIN || e.Reason == PINLocked || e.Reason == PromptRequired || e.Reason == Cancelled)
}

// osRefused reports whether the key will never do what it was asked.
func osRefused(err error) bool {
	e, ok := err.(*Error)
	return ok && e.Reason == Algorithm
}

// Decrypt decrypts with PKCS #1 v1.5 (opts nil or *rsa.PKCS1v15DecryptOptions)
// or OAEP (*rsa.OAEPOptions, without a label). random is not used.
//
// An error matches onecrypto.ErrKeyUnavailable only when the ciphertext was
// never given to the system. Every failure after that is the same error, which
// matches rsa.ErrDecryption and both onecrypto.ErrWrongKey and ErrTampered.
//
// With PKCS1v15DecryptOptions.SessionKeyLen set, a ciphertext the system was
// given always yields that many octets and no error: the message if the padding
// and length are right, and otherwise a stand-in that depends only on a secret,
// the public key and the ciphertext. The secret is
// [OSKeyOptions.StandInSecret] or, without one, comes from a raw RSA
// decryption with the private key. A signature is never used for it, as others
// may be able to ask the key for one. A key that does not decrypt without
// padding is then not given the ciphertext: the error matches
// [ErrStandInSecretRequired], and setting StandInSecret is the remedy. OpenPGP
// messages are read without a session key length and need no secret.
//
// Without SessionKeyLen the error tells whether the padding was right, as that
// of crypto/rsa does. A program that lets the sender of a ciphertext learn
// this, by its answer or by its timing, lets the sender decrypt other
// ciphertexts for the key (Bleichenbacher's attack).
//
// Where the key decrypts without padding the padding is removed here in
// constant time. Otherwise the system removes it, and what its timing tells
// cannot be helped.
//
// The first decryption with a key is preceded by one private operation on a
// fixed value: a raw decryption, or for a key that has none a signature, which
// is thrown away. It lets a key that needs a window be reported as
// [ErrPromptRequired] before the ciphertext is sent.
func (k *OSRSAKey) Decrypt(_ io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	sessionKey := 0
	var oaep *rsa.OAEPOptions
	switch o := opts.(type) {
	case nil:
	case *rsa.PKCS1v15DecryptOptions:
		if o != nil {
			sessionKey = o.SessionKeyLen
		}
	case *rsa.OAEPOptions:
		if o == nil || o.Label != nil {
			return nil, unsupported("OAEP is read without a label")
		}
		oaep = o
	default:
		return nil, unsupported("decryption options of this type")
	}
	size := k.size()
	if sessionKey < 0 || sessionKey > size-11 {
		return nil, unsupported("the session key length does not fit the key")
	}
	var scheme osScheme
	if oaep != nil {
		var ok bool
		if scheme, ok = oaepScheme(oaep); !ok {
			return nil, unsupported("OAEP with this hash")
		}
	}
	// Anyone can see that a ciphertext is not one for this key.
	if len(ciphertext) != size || bytes.Compare(ciphertext, k.public.N.FillBytes(make([]byte, size))) >= 0 {
		return nil, errDecryption
	}
	ciphertext = bytes.Clone(ciphertext)

	var out, standIn []byte
	raw, sent := false, false
	err := k.use(func(b osBackend) error {
		if oaep != nil && !b.supports(scheme) {
			return unsupported("the key does not decrypt with these options")
		}
		if err := k.probe(b); err != nil {
			return err
		}
		if oaep == nil {
			raw = k.raw
			scheme = osScheme{padding: osDecryptPKCS1v15}
			if raw {
				scheme.padding = osRaw
			} else if !b.supports(scheme) {
				return unsupported("the key does not decrypt")
			}
		}
		// The stand-in is made before the ciphertext is sent, so that making it
		// cannot depend on what the system answers.
		if sessionKey > 0 {
			if k.standIn == nil {
				return errNoOSStandIn
			}
			var err error
			if standIn, err = standin.Key(k.standIn, k.public, ciphertext, sessionKey); err != nil {
				return err
			}
		}
		sent = true
		var err error
		out, err = b.decrypt(scheme, ciphertext)
		return err
	})
	defer clear(out)
	switch {
	case !sent:
		return nil, unattempted(err)
	case oaep != nil:
		// RFC 8017 7.1.1: a message has at most k - 2hLen - 2 octets.
		if err != nil || len(out) > size-2*oaep.Hash.Size()-2 {
			return nil, errDecryption
		}
		return bytes.Clone(out), nil
	case err == nil && raw && len(out) <= size:
		// A provider may drop the leading zeros of the block.
		em := make([]byte, size)
		defer clear(em)
		copy(em[size-len(out):], out)
		if standIn != nil {
			return unpadSessionKey(em, standIn), nil
		}
		if message, valid := unpad(em); valid == 1 {
			return message, nil
		}
		return nil, errDecryption
	case standIn != nil:
		if err == nil && !raw && len(out) == sessionKey {
			return bytes.Clone(out), nil
		}
		return standIn, nil
	case err == nil && !raw && len(out) <= size-11:
		return bytes.Clone(out), nil
	}
	return nil, errDecryption
}

// OSECKey is an EC key of the operating system on P-256, P-384 or P-521: a
// crypto.Signer and a onecrypto.KeyAgreer. A key usually allows one of the two.
type OSECKey struct {
	osKey
	public *ecdsa.PublicKey

	// probed is guarded by mu.
	probed bool
}

// String names the key without anything of it.
func (k *OSECKey) String() string { return "hwkeys operating-system EC private key" }

// GoString is String, so that the options are not printed.
func (k *OSECKey) GoString() string { return k.String() }

// Supports reports whether the key can sign with opts.
func (k *OSECKey) Supports(opts crypto.SignerOpts) bool {
	return opts != nil && osHash(opts.HashFunc()) && k.supports(osScheme{padding: osECDSA, hash: opts.HashFunc()})
}

// Sign signs a digest and returns the signature in DER, verified with the
// public key before it is returned. opts may be nil. random is not used.
func (k *OSECKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if len(digest) == 0 || len(digest) > 64 || opts != nil && opts.HashFunc() != 0 && len(digest) != opts.HashFunc().Size() {
		return nil, unsupported("ECDSA signs a digest")
	}
	// FIPS 186-5 6.4: of a longer digest the leftmost bits count. The order of
	// P-521 is longer than any digest.
	cut := bytes.Clone(digest[:min(len(digest), fieldSize(k.public.Curve))])
	var sig []byte
	err := k.use(func(b osBackend) error {
		s := osScheme{padding: osECDSA}
		for _, h := range []crypto.Hash{crypto.SHA1, crypto.SHA256, crypto.SHA384, crypto.SHA512} {
			if h.Size() == len(cut) {
				s.hash = h
			}
		}
		if !b.supports(s) {
			return unsupported("the key does not sign a digest of this length")
		}
		var err error
		sig, err = b.sign(s, cut)
		return err
	})
	if err != nil {
		return nil, err
	}
	return k.checked(digest, sig, opts)
}

// SharedSecret returns the ECDH secret with another party's uncompressed point:
// the x-coordinate of the product, with no key derivation. The point is checked
// before the system sees it. Every failure after that reads as wrong key or
// altered data.
//
// The first use is preceded by one agreement with the key's own point, so that
// a key the system will not use can be reported as such.
func (k *OSECKey) SharedSecret(peer []byte) ([]byte, error) {
	valid := false
	for _, c := range nistCurves {
		if c.curve == k.public.Curve {
			_, err := c.ecdh.NewPublicKey(peer)
			valid = err == nil
		}
	}
	if !valid {
		return nil, errs.New(errs.ErrFormat, "hwkeys: invalid ECDH public key")
	}
	var secret []byte
	sent := false
	err := k.use(func(b osBackend) error {
		if !b.supports(osScheme{padding: osECDH}) {
			return unsupported("the key is not one for key agreement")
		}
		if !k.probed {
			own, err := k.public.ECDH()
			if err != nil {
				return err
			}
			fixed, err := b.agree(own.Bytes())
			clear(fixed)
			if err != nil {
				return err
			}
			k.probed = true
		}
		sent = true
		var err error
		secret, err = b.agree(bytes.Clone(peer))
		return err
	})
	switch {
	case !sent:
		return nil, unattempted(err)
	case err != nil || len(secret) != fieldSize(k.public.Curve):
		return nil, errDecryption
	}
	return secret, nil
}
