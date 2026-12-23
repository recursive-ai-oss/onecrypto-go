package hwkeys

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"io"

	"recursiveai.org/go/onecrypto/hwkeys/internal/pkcs11"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/standin"
)

// SupportsDecryption reports whether the key can decrypt with opts, as far as
// that can be said without decrypting. It is false for a PKCS #1 v1.5 session
// key where [RSAKey.Decrypt] would refuse for want of a stand-in secret.
func (k *RSAKey) SupportsDecryption(opts crypto.DecrypterOpts) bool {
	switch o := opts.(type) {
	case nil, *rsa.PKCS1v15DecryptOptions:
		sessionKey := 0
		if p, ok := o.(*rsa.PKCS1v15DecryptOptions); ok && p != nil {
			sessionKey = p.SessionKeyLen
		}
		if sessionKey < 0 || sessionKey > k.size()-11 {
			return false
		}
		return k.use(func(*pkcs11.Lib) error {
			raw := k.session.offers(pkcs11.CKMRSAX509)
			if sessionKey > 0 && !raw && len(k.session.opts.StandInSecret) == 0 {
				return errNoStandIn
			}
			if k.info.Decrypt && raw {
				return nil
			}
			return k.allowed(k.info.Decrypt, pkcs11.CKMRSAPKCS)
		}) == nil
	case *rsa.OAEPOptions:
		if o == nil || o.Label != nil {
			return false
		}
		return k.supports(k.info.Decrypt, pkcs11.CKMRSAPKCSOAEP)
	}
	return false
}

// Decrypt decrypts with PKCS #1 v1.5 (opts nil or *rsa.PKCS1v15DecryptOptions)
// or OAEP (*rsa.OAEPOptions, without a label). random is not used.
//
// An error matches onecrypto.ErrKeyUnavailable only when the ciphertext was
// never sent to the token. Every failure after that is the same error, which
// matches rsa.ErrDecryption and both onecrypto.ErrWrongKey and ErrTampered.
//
// With PKCS1v15DecryptOptions.SessionKeyLen set, a ciphertext the token was
// sent always yields that many octets and no error: the message if the padding
// and length are right, and otherwise a stand-in that depends only on a secret,
// the public key and the ciphertext. The secret is
// [SessionOptions.StandInSecret] or, without one, comes from a raw RSA
// decryption with the private key. A signature is never used for it, as others
// may be able to ask the key for one. A key the token offers no raw RSA for, as
// with many smartcards, is not asked to decrypt: the error matches
// [ErrStandInSecretRequired], and setting StandInSecret is the remedy. OpenPGP
// messages are read without a session key length and need no secret.
//
// Without SessionKeyLen the error tells whether the padding was right, as that
// of crypto/rsa does. A program that lets the sender of a ciphertext learn
// this, by its answer or by its timing, lets the sender decrypt other
// ciphertexts for the key (Bleichenbacher's attack).
//
// Where the token offers raw RSA (CKM_RSA_X_509) the padding is removed here in
// constant time. Otherwise the token removes it, and what its timing tells
// cannot be helped.
func (k *RSAKey) Decrypt(_ io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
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
	// Anyone can see that a ciphertext is not one for this key.
	if len(ciphertext) != size || bytes.Compare(ciphertext, k.public.N.FillBytes(make([]byte, size))) >= 0 {
		return nil, errDecryption
	}
	ciphertext = bytes.Clone(ciphertext)
	if oaep != nil {
		return k.decryptOAEP(ciphertext, oaep)
	}

	var out, standIn []byte
	raw, sent := false, false
	err := k.use(func(l *pkcs11.Lib) error {
		if !k.info.Decrypt {
			return fail(NotAllowed, "the key may not decrypt")
		}
		// The stand-in is made before the ciphertext is sent, so that making it
		// cannot depend on what the token answers.
		if sessionKey > 0 {
			secret, err := k.standInSecret(l)
			if err != nil {
				return err
			}
			if standIn, err = standin.Key(secret, k.public, ciphertext, sessionKey); err != nil {
				return err
			}
		}
		var err error = fail(Algorithm, "the token does not offer the mechanism for this")
		if k.session.offers(pkcs11.CKMRSAX509) {
			err = l.DecryptInit(k.session.handle, pkcs11.Mechanism{Type: pkcs11.CKMRSAX509}, k.object)
			raw = err == nil
		}
		if !raw && k.session.offers(pkcs11.CKMRSAPKCS) {
			err = l.DecryptInit(k.session.handle, pkcs11.Mechanism{Type: pkcs11.CKMRSAPKCS}, k.object)
		}
		if err != nil {
			return err
		}
		sent = true
		out, err = l.Decrypt(k.session.handle, ciphertext, size)
		return err
	})
	defer clear(out)
	if !sent {
		return nil, unattempted(err)
	}
	var message []byte
	valid := 0
	switch {
	case err != nil:
	case raw:
		// Some modules drop the leading zeros of the block.
		em := make([]byte, size)
		defer clear(em)
		copy(em[size-len(out):], out)
		if standIn != nil {
			return unpadSessionKey(em, standIn), nil
		}
		message, valid = unpad(em)
	case len(out) <= size-11:
		if standIn != nil {
			if len(out) == sessionKey {
				return bytes.Clone(out), nil
			}
			return standIn, nil
		}
		message, valid = bytes.Clone(out), 1
	}
	if standIn != nil {
		return standIn, nil
	}
	if valid != 1 {
		return nil, errDecryption
	}
	return message, nil
}

func (k *RSAKey) decryptOAEP(ciphertext []byte, o *rsa.OAEPOptions) ([]byte, error) {
	mgf := o.MGFHash
	if mgf == 0 {
		mgf = o.Hash
	}
	h, known := hashes[o.Hash]
	g, knownMGF := hashes[mgf]
	if !known || !knownMGF {
		return nil, unsupported("OAEP with this hash")
	}
	var out []byte
	sent := false
	err := k.use(func(l *pkcs11.Lib) error {
		if err := k.allowed(k.info.Decrypt, pkcs11.CKMRSAPKCSOAEP); err != nil {
			return err
		}
		m := pkcs11.Mechanism{Type: pkcs11.CKMRSAPKCSOAEP, Param: pkcs11.OAEPParams(h.mechanism, g.mgf)}
		if err := l.DecryptInit(k.session.handle, m, k.object); err != nil {
			// Nothing but the parameters can be at fault yet, and some modules
			// say so with a code of no particular meaning.
			if e, ok := err.(*pkcs11.Error); ok && e.RV == pkcs11.CKRArgumentsBad {
				return &Error{Reason: Algorithm, Function: e.Function, Code: e.RV}
			}
			return err
		}
		sent = true
		var err error
		out, err = l.Decrypt(k.session.handle, ciphertext, k.size())
		return err
	})
	switch {
	case !sent:
		return nil, unattempted(err)
	// RFC 8017 7.1.1: a message has at most k - 2hLen - 2 octets.
	case err != nil || len(out) > k.size()-2*o.Hash.Size()-2:
		return nil, errDecryption
	}
	return out, nil
}

var errNoStandIn = errs.Tag(errs.New(errs.ErrPolicy,
	"hwkeys: this key gives no repeatable secret for a PKCS #1 v1.5 stand-in: set SessionOptions.StandInSecret "+
		"to 32 random bytes that you store and reuse, and open the session again"), ErrStandInSecretRequired)

// standInSecret is called with the module locked, before anything is decrypted.
func (k *RSAKey) standInSecret(l *pkcs11.Lib) ([]byte, error) {
	if s := k.session.opts.StandInSecret; len(s) != 0 {
		return s, nil
	}
	if k.standIn != nil {
		return k.standIn, nil
	}
	// The raw private operation on a fixed value gives the same secret every
	// time, which only someone who can already decrypt with the key can
	// compute. A signature would not do, even of a fixed value: others may be
	// able to ask the key for it, and with it compute the stand-ins, which
	// tells them whether a padding was right. Nothing random would do either:
	// it would differ between two openings of the key, which shows the same to
	// whoever sends a ciphertext twice.
	if !k.session.offers(pkcs11.CKMRSAX509) {
		return nil, errNoStandIn
	}
	fixed := sha256.Sum256([]byte("onecrypto stand-in secret for keys in a token"))
	block := make([]byte, k.size())
	copy(block[len(block)-len(fixed):], fixed[:])
	var value []byte
	err := l.DecryptInit(k.session.handle, pkcs11.Mechanism{Type: pkcs11.CKMRSAX509}, k.object)
	if err == nil {
		value, err = l.Decrypt(k.session.handle, block, k.size())
	}
	switch {
	case err != nil && !refused(err):
		return nil, err
	case err != nil || len(value) == 0:
		return nil, errNoStandIn
	}
	sum := sha256.Sum256(value)
	clear(value)
	k.standIn = sum[:]
	return k.standIn, nil
}

// refused reports whether the token will not do an operation at all, as
// opposed to having failed at it.
func refused(err error) bool {
	e, ok := err.(*pkcs11.Error)
	if !ok || e.Lie != "" {
		return false
	}
	switch e.RV {
	case pkcs11.CKRMechanismInvalid, pkcs11.CKRMechanismParamInvalid, pkcs11.CKRKeyFunctionNotPermitted,
		pkcs11.CKRKeyTypeInconsistent, pkcs11.CKRDataInvalid:
		return true
	}
	return false
}

// padding checks em against RFC 8017 7.2.2 without a branch or an index that
// depends on it. at is the position of the zero that ends the padding.
func padding(em []byte) (at, valid int) {
	valid = subtle.ConstantTimeByteEq(em[0], 0) & subtle.ConstantTimeByteEq(em[1], 2)
	looking := 1
	for i := 2; i < len(em); i++ {
		zero := subtle.ConstantTimeByteEq(em[i], 0)
		at = subtle.ConstantTimeSelect(looking&zero, i, at)
		looking &^= zero
	}
	// At least eight non-zero octets of padding.
	valid &= (1 - looking) & subtle.ConstantTimeLessOrEq(10, at)
	return at, valid
}

// unpadSessionKey returns the message of em if it is well padded and as long as
// standIn, and standIn otherwise, in the same steps either way.
func unpadSessionKey(em, standIn []byte) []byte {
	at, valid := padding(em)
	valid &= subtle.ConstantTimeEq(int32(len(em)-at-1), int32(len(standIn)))
	out := bytes.Clone(standIn)
	subtle.ConstantTimeCopy(valid, out, em[len(em)-len(out):])
	return out
}

// unpad returns the message of em. Its caller asked to be told whether the
// padding was right.
func unpad(em []byte) ([]byte, int) {
	at, valid := padding(em)
	if valid != 1 {
		return nil, 0
	}
	return bytes.Clone(em[at+1:]), 1
}
