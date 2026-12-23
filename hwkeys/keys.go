package hwkeys

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"io"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/hwkeys/internal/pkcs11"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/sigcheck"
)

// Key is a private key on a token: an [RSAKey], an [ECKey] or an [EdKey]. It
// is a crypto.Signer, and usable until its session is closed or the user logs
// out: see [Session.Logout].
type Key interface {
	crypto.Signer
	// Info returns what the token says about the key.
	Info() KeyInfo
	// Supports reports whether the key can sign with opts.
	Supports(opts crypto.SignerOpts) bool

	base() *keyBase
}

type keyBase struct {
	session *Session
	object  uint64
	info    KeyInfo
	public  crypto.PublicKey
	// ended is set once the key is destroyed or the token no longer knows it.
	// It is guarded by the module's lock.
	ended bool
}

func (k *keyBase) base() *keyBase { return k }

// Public returns the public key.
func (k *keyBase) Public() crypto.PublicKey { return k.public }

// Info returns what the token says about the key.
func (k *keyBase) Info() KeyInfo {
	i := k.info
	i.ID = bytes.Clone(i.ID)
	return i
}

// String names the key without anything of it.
func (k *keyBase) String() string { return "hwkeys " + k.info.Type.String() + " private key" }

// GoString is String, so that the session and its options are not printed.
func (k *keyBase) GoString() string { return k.String() }

// use runs f with the module locked, the session open and the key in place.
func (k *keyBase) use(f func(*pkcs11.Lib) error) error {
	return k.session.use(func(l *pkcs11.Lib) error {
		if k.ended {
			return errKeyEnded
		}
		// The token is asked for the key before anything is sent to it: it
		// ends keys on a logout, in any session, and not every operation has a
		// step of its own that would tell.
		if _, _, err := l.GetAttribute(k.session.handle, k.object, pkcs11.CKAClass); err != nil {
			var p *pkcs11.Error
			if errors.As(err, &p) && p.Lie == "" &&
				(p.RV == pkcs11.CKRObjectHandleInvalid || p.RV == pkcs11.CKRKeyHandleInvalid) {
				k.ended = true
				return errKeyEnded
			}
			return err
		}
		return f(l)
	})
}

var errKeyEnded = &Error{Reason: Closed, Err: errors.New("the key was destroyed, or the token ended it at a logout")}

// allowed is called with the module locked.
func (k *keyBase) allowed(usage bool, mechanism uint64) error {
	if !usage {
		return fail(NotAllowed, "the key may not be used for it")
	}
	if !k.session.offers(mechanism) {
		return fail(Algorithm, "the token does not offer the mechanism for this")
	}
	return nil
}

func (k *keyBase) supports(usage bool, mechanism uint64) bool {
	return k.use(func(*pkcs11.Lib) error { return k.allowed(usage, mechanism) }) == nil
}

// signWith asks the token for a signature of size octets at most.
func (k *keyBase) signWith(m pkcs11.Mechanism, data []byte, size int) ([]byte, error) {
	var sig []byte
	started := false
	err := k.use(func(l *pkcs11.Lib) error {
		if err := k.allowed(k.info.Sign, m.Type); err != nil {
			return err
		}
		if err := l.SignInit(k.session.handle, m, k.object); err != nil {
			return err
		}
		started = true
		var err error
		sig, err = l.Sign(k.session.handle, data)
		if err == nil && len(sig) > size {
			// As with a public key that is not the private key's.
			return errBadSignature
		}
		return err
	})
	switch {
	case err == nil:
		return sig, nil
	case !started:
		err = unattempted(err)
	}
	return nil, err
}

var errBadSignature = &Error{Reason: BadSignature}

// checked releases sig only if it verifies under the public key, or if it
// cannot be checked and the session allows that.
func (k *keyBase) checked(input, sig []byte, opts crypto.SignerOpts) ([]byte, error) {
	if p, ok := k.public.(*rsa.PublicKey); ok && p.N.BitLen() < 1024 {
		if k.session.opts.AllowUncheckedSignatures {
			return sig, nil
		}
		return nil, fail(Algorithm, "a signature of so small a key cannot be checked")
	}
	if !sigcheck.Verify(k.public, input, sig, opts) {
		return nil, errBadSignature
	}
	return sig, nil
}

type hashMechanism struct {
	mechanism, mgf uint64
	// prefix is the DER of DigestInfo up to the digest (RFC 8017 9.2 note 1).
	prefix string
}

var hashes = map[crypto.Hash]hashMechanism{
	crypto.SHA1: {pkcs11.CKMSHA1, pkcs11.CKGMGF1SHA1,
		"\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14"},
	crypto.SHA224: {pkcs11.CKMSHA224, pkcs11.CKGMGF1SHA224,
		"\x30\x2d\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x04\x05\x00\x04\x1c"},
	crypto.SHA256: {pkcs11.CKMSHA256, pkcs11.CKGMGF1SHA256,
		"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20"},
	crypto.SHA384: {pkcs11.CKMSHA384, pkcs11.CKGMGF1SHA384,
		"\x30\x41\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\x04\x30"},
	crypto.SHA512: {pkcs11.CKMSHA512, pkcs11.CKGMGF1SHA512,
		"\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40"},
}

func unsupported(what string) error { return unattempted(fail(Algorithm, what)) }

// RSAKey is an RSA key on a token: a crypto.Signer and a crypto.Decrypter.
type RSAKey struct {
	keyBase
	public *rsa.PublicKey
	// standIn is guarded by the module's lock.
	standIn []byte
}

func (k *RSAKey) size() int { return (k.public.N.BitLen() + 7) / 8 }

func signMechanism(opts crypto.SignerOpts) uint64 {
	if _, pss := opts.(*rsa.PSSOptions); pss {
		return pkcs11.CKMRSAPKCSPSS
	}
	return pkcs11.CKMRSAPKCS
}

// Supports reports whether the key can sign with opts: PKCS #1 v1.5 or, with
// *rsa.PSSOptions, RSASSA-PSS, with SHA-1 or SHA-2.
func (k *RSAKey) Supports(opts crypto.SignerOpts) bool {
	if opts == nil {
		return false
	}
	_, known := hashes[opts.HashFunc()]
	return known && k.supports(k.info.Sign, signMechanism(opts))
}

// Sign signs a digest as *rsa.PrivateKey does: PKCS #1 v1.5, or RSASSA-PSS
// with *rsa.PSSOptions. The signature is checked before it is returned. random
// is not used: the token has its own.
func (k *RSAKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil {
		return nil, unsupported("RSA signatures need a hash")
	}
	hash := opts.HashFunc()
	h, known := hashes[hash]
	if !known || len(digest) != hash.Size() {
		return nil, unsupported("RSA signatures take a SHA-1 or SHA-2 digest")
	}
	m := pkcs11.Mechanism{Type: signMechanism(opts)}
	data := digest
	if pss, ok := opts.(*rsa.PSSOptions); ok {
		// RFC 8017 9.1.1: the encoded message has one bit less than the
		// modulus.
		salt, most := pss.SaltLength, (k.public.N.BitLen()+6)/8-hash.Size()-2
		switch salt {
		case rsa.PSSSaltLengthEqualsHash:
			salt = hash.Size()
		case rsa.PSSSaltLengthAuto:
			salt = most
		}
		if salt < 0 || salt > most {
			return nil, unsupported("the salt length does not fit the key")
		}
		m.Param = pkcs11.PSSParams(h.mechanism, h.mgf, uint64(salt))
	} else {
		data = append([]byte(h.prefix), digest...)
	}
	sig, err := k.signWith(m, data, k.size())
	if err != nil {
		return nil, err
	}
	if len(sig) != k.size() {
		return nil, errBadSignature
	}
	return k.checked(digest, sig, opts)
}

// ECKey is an ECDSA and ECDH key on a token, on a NIST or Brainpool curve: a
// crypto.Signer and a onecrypto.KeyAgreer. Its public key is an
// *ecdsa.PublicKey or a *brainpool.PublicKey.
type ECKey struct{ keyBase }

// size is the length in octets of a coordinate and of the order.
func (k *ECKey) size() int {
	if p, ok := k.public.(*ecdsa.PublicKey); ok {
		return fieldSize(p.Curve)
	}
	return sigcheck.OrderSize(k.public)
}

// Supports reports whether the key can sign with opts.
func (k *ECKey) Supports(opts crypto.SignerOpts) bool {
	if opts == nil {
		return false
	}
	_, known := hashes[opts.HashFunc()]
	return known && k.supports(k.info.Sign, pkcs11.CKMECDSA)
}

// Sign signs a digest and returns the signature in DER, checked against the
// public key. opts may be nil. random is not used: the token has its own.
func (k *ECKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if len(digest) == 0 || len(digest) > 64 || opts != nil && opts.HashFunc() != 0 && len(digest) != opts.HashFunc().Size() {
		return nil, unsupported("ECDSA signs a digest")
	}
	n := k.size()
	// FIPS 186-5 6.4: of a longer digest the leftmost bits count, and not every
	// token cuts it itself. The order of P-521 is longer than any digest.
	raw, err := k.signWith(pkcs11.Mechanism{Type: pkcs11.CKMECDSA}, digest[:min(len(digest), n)], 2*n)
	if err != nil {
		return nil, err
	}
	// PKCS #11 v3.1 6.3.1: r and s, of one length.
	if len(raw) == 0 || len(raw)%2 != 0 {
		return nil, errBadSignature
	}
	return k.checked(digest, sigcheck.DER(raw[:len(raw)/2], raw[len(raw)/2:]), opts)
}

// SharedSecret returns the ECDH secret with another party's uncompressed point:
// the x-coordinate of the product, with no key derivation. The point is checked
// before the token sees it. Every failure after that reads as wrong key or
// altered data.
func (k *ECKey) SharedSecret(peer []byte) ([]byte, error) {
	switch p := k.public.(type) {
	case *ecdsa.PublicKey:
		ok := false
		for _, c := range nistCurves {
			if c.curve == p.Curve {
				_, err := c.ecdh.NewPublicKey(peer)
				ok = err == nil
			}
		}
		if !ok {
			return nil, errs.New(errs.ErrFormat, "hwkeys: invalid ECDH public key")
		}
	case *brainpool.PublicKey:
		if _, err := brainpool.NewPublicKey(p.Curve(), peer); err != nil {
			return nil, err
		}
	}
	n := k.size()
	var secret []byte
	sent := false
	err := k.use(func(l *pkcs11.Lib) error {
		if err := k.allowed(k.info.Derive, pkcs11.CKMECDH1Derive); err != nil {
			return err
		}
		template := []pkcs11.Attribute{l.Ulong(pkcs11.CKAClass, pkcs11.CKOSecretKey),
			l.Ulong(pkcs11.CKAKeyType, pkcs11.CKKGenericSecret), pkcs11.Bool(pkcs11.CKAToken, false),
			pkcs11.Bool(pkcs11.CKASensitive, false), pkcs11.Bool(pkcs11.CKAExtractable, true),
			l.Ulong(pkcs11.CKAValueLen, uint64(n))}
		derive := func(public []byte) (uint64, error) {
			m := pkcs11.Mechanism{Type: pkcs11.CKMECDH1Derive, Param: pkcs11.ECDH1Params(public)}
			return l.DeriveKey(k.session.handle, m, k.object, template)
		}
		sent = true
		h, err := derive(peer)
		if err != nil {
			// Some modules read the point only in a DER OCTET STRING. The point
			// is public, so trying again tells nobody anything.
			wrapped := []byte{4, byte(len(peer))}
			if len(peer) >= 128 {
				wrapped = []byte{4, 0x81, byte(len(peer))}
			}
			if h, err = derive(append(wrapped, peer...)); err != nil {
				return err
			}
		}
		defer l.DestroyObject(k.session.handle, h)
		v, _, err := l.GetAttribute(k.session.handle, h, pkcs11.CKAValue)
		if err != nil {
			return err
		}
		if len(v) != n {
			return fail(Device, "a shared secret of the wrong length")
		}
		secret = v
		return nil
	})
	switch {
	case err == nil:
		return secret, nil
	case sent:
		return nil, errDecryption
	}
	return nil, unattempted(err)
}

// EdKey is an Ed25519 or Ed448 key on a token: a crypto.Signer of messages.
type EdKey struct{ keyBase }

// edOptions returns the context to sign with, and whether opts can be served:
// pure EdDSA, with a context for Ed448 only.
func (k *EdKey) edOptions(opts crypto.SignerOpts) (string, bool) {
	_, is448 := k.public.(ed448.PublicKey)
	switch o := opts.(type) {
	case *ed25519.Options:
		return "", o != nil && !is448 && o.Hash == 0 && o.Context == ""
	case *ed448.Options:
		if o == nil || !is448 || len(o.Context) > 255 {
			return "", false
		}
		return o.Context, true
	}
	return "", opts == nil || opts.HashFunc() == 0
}

// Supports reports whether the key can sign with opts.
func (k *EdKey) Supports(opts crypto.SignerOpts) bool {
	_, ok := k.edOptions(opts)
	return ok && k.supports(k.info.Sign, pkcs11.CKMEdDSA)
}

// Sign signs a message, checked against the public key before it is returned.
// random is not used.
func (k *EdKey) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	context, ok := k.edOptions(opts)
	if !ok {
		return nil, unsupported("only pure EdDSA is signed, with a context for Ed448 only")
	}
	m := pkcs11.Mechanism{Type: pkcs11.CKMEdDSA}
	check, size := crypto.SignerOpts(&ed25519.Options{}), ed25519.SignatureSize
	if _, is448 := k.public.(ed448.PublicKey); is448 {
		// PKCS #11 v3.1 6.3.14: Ed448 takes parameters, Ed25519 none.
		m.Param = pkcs11.EdDSAParams([]byte(context))
		check, size = &ed448.Options{Context: context}, ed448.SignatureSize
	}
	message = bytes.Clone(message)
	sig, err := k.signWith(m, message, size)
	if err != nil {
		return nil, err
	}
	return k.checked(message, sig, check)
}

// SignRaw signs data with any mechanism of the token, for what the keys'
// methods do not cover. The result is as the token gives it. It is checked for
// CKM_RSA_PKCS, CKM_ECDSA and CKM_EDDSA without parameters; any other needs
// [SessionOptions.AllowUncheckedSignatures].
func (s *Session) SignRaw(key Key, mechanism Mechanism, parameter, data []byte) ([]byte, error) {
	if _, err := s.own(key); err != nil {
		return nil, err
	}
	k := key.base()
	m := pkcs11.Mechanism{Type: uint64(mechanism)}
	if parameter != nil {
		p := bytes.Clone(parameter)
		m.Param = pkcs11.Bytes(p)
	}
	data = bytes.Clone(data)
	var check func(sig []byte) bool
	if parameter == nil {
		switch pub := k.public.(type) {
		case *rsa.PublicKey:
			if m.Type == pkcs11.CKMRSAPKCS && pub.N.BitLen() >= 1024 {
				check = func(sig []byte) bool { return rsa.VerifyPKCS1v15(pub, 0, data, sig) == nil }
			}
		case *ecdsa.PublicKey, *brainpool.PublicKey:
			if m.Type == pkcs11.CKMECDSA {
				check = func(sig []byte) bool {
					return len(sig) > 0 && len(sig)%2 == 0 &&
						sigcheck.Verify(pub, data, sigcheck.DER(sig[:len(sig)/2], sig[len(sig)/2:]), crypto.Hash(0))
				}
			}
		case ed25519.PublicKey:
			if m.Type == pkcs11.CKMEdDSA {
				check = func(sig []byte) bool { return sigcheck.Verify(pub, data, sig, &ed25519.Options{}) }
			}
		}
	}
	if check == nil && !s.opts.AllowUncheckedSignatures {
		return nil, unsupported("a signature of this mechanism cannot be checked")
	}
	sig, err := k.signWith(m, data, 1<<16) // the most any mechanism gives
	if err != nil {
		return nil, err
	}
	if check != nil && !check(sig) {
		return nil, errBadSignature
	}
	return sig, nil
}
