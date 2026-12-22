package agent

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/sigcheck"
	"recursiveai.org/go/onecrypto/internal/standin"
	"recursiveai.org/go/onecrypto/x448"
)

// GPGRSAKey is an RSA key held by a gpg-agent: a crypto.Signer for PKCS #1
// v1.5 (an agent does not sign with RSASSA-PSS) and a crypto.Decrypter for
// PKCS #1 v1.5 and OAEP.
type GPGRSAKey struct {
	gpgKey
	secret *standInCache
}

// Supports reports whether the key can sign with opts.
func (k *GPGRSAKey) Supports(opts crypto.SignerOpts) bool {
	_, pss := opts.(*rsa.PSSOptions)
	return opts != nil && !pss && gcryHash(opts.HashFunc()) != 0
}

// SupportsDecryption reports whether the key can decrypt with opts.
func (k *GPGRSAKey) SupportsDecryption(opts crypto.DecrypterOpts) bool {
	switch o := opts.(type) {
	case nil, *rsa.PKCS1v15DecryptOptions:
		return true
	case *rsa.OAEPOptions:
		return o != nil && o.Hash.Available()
	}
	return false
}

// Sign signs digest, the hash opts names. random is not used.
func (k *GPGRSAKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if !k.Supports(opts) {
		return nil, fail(Algorithm)
	}
	h := opts.HashFunc()
	if len(digest) != h.Size() {
		return nil, fail(Argument)
	}
	v, err := k.pksign(h, digest, "rsa")
	if err != nil {
		return nil, err
	}
	s, ok := v.value("s")
	size := (k.public.(*rsa.PublicKey).N.BitLen() + 7) / 8
	// libgcrypt drops leading zeros.
	if !ok || len(s) > size+1 {
		return nil, fail(Protocol)
	}
	for len(s) > size && s[0] == 0 {
		s = s[1:]
	}
	if len(s) > size {
		return nil, fail(Protocol)
	}
	sig := make([]byte, size)
	copy(sig[size-len(s):], s)
	if !sigcheck.Verify(k.public, digest, sig, opts) {
		return nil, fail(BadSignature)
	}
	return sig, nil
}

// raw returns ciphertext to the private exponent, as long as the modulus. When
// unpadded is true the key's holder removed the PKCS #1 v1.5 padding itself,
// and the result is the message as it is.
func (k *GPGRSAKey) raw(ciphertext []byte) (out []byte, unpadded bool, err error) {
	size := (k.public.(*rsa.PublicKey).N.BitLen() + 7) / 8
	v, unpadded, err := k.decrypt(encValue("rsa", "a", ciphertext))
	if err != nil {
		return nil, false, err
	}
	if unpadded {
		return v, true, nil
	}
	defer clear(v)
	n := v
	if len(n) == size+1 && n[0] == 0 {
		n = n[1:]
	}
	if len(n) > size {
		return nil, false, fail(Protocol)
	}
	out = make([]byte, size)
	copy(out[size-len(n):], n)
	return out, false, nil
}

// standInSecret is a secret only the holder of the key can compute, the same in
// every process: the hash of the decryption of a fixed value.
func (k *GPGRSAKey) standInSecret() ([]byte, error) {
	if len(k.gpg.opts.StandInSecret) != 0 {
		return k.gpg.opts.StandInSecret, nil
	}
	k.secret.mu.Lock()
	defer k.secret.mu.Unlock()
	if k.secret.secret == nil {
		size := (k.public.(*rsa.PublicKey).N.BitLen() + 7) / 8
		fixed := make([]byte, size)
		// Below the modulus, whose first octet is not zero.
		block := sha256.Sum256([]byte("onecrypto stand-in secret for keys in a gpg-agent"))
		for i := 1; i < size; i += len(block) {
			block = sha256.Sum256(block[:])
			copy(fixed[i:], block[:])
		}
		m, unpadded, err := k.raw(fixed)
		if err != nil {
			return nil, err
		}
		if unpadded {
			// Not the private operation on the fixed value.
			clear(m)
			return nil, &Error{Reason: Refused, Err: errors.New("the key holder removes the padding itself")}
		}
		sum := sha256.Sum256(m)
		clear(m)
		k.secret.secret = sum[:]
	}
	return k.secret.secret, nil
}

// Decrypt decrypts with PKCS #1 v1.5 (opts nil or *rsa.PKCS1v15DecryptOptions)
// or OAEP (*rsa.OAEPOptions). The agent does the private-key operation. The
// padding is removed here, unless the agent says that a smart card or token
// has removed it.
//
// With a SessionKeyLen, a ciphertext whose padding is wrong gives that many
// stand-in bytes and no error, the same ones every time and in every process,
// as cms asks of a key held elsewhere; the secret they come from is
// GPGOptions.StandInSecret, or takes one more decryption by the agent, once
// per key value. A card or token checks the padding itself and refuses that
// extra decryption, so without GPGOptions.StandInSecret a ciphertext with wrong
// padding, or a plaintext of another length, is then an error, and the caller
// has to go on with a stand-in of its own, as packages cms and openpgp do.
// Without a SessionKeyLen, PKCS #1 v1.5 tells whoever sees the error whether
// the padding was right: never answer strangers that way. random is not used.
//
// An error matches onecrypto.ErrKeyUnavailable when the agent was not reached,
// or did not take the key, before it was sent the ciphertext.
func (k *GPGRSAKey) Decrypt(_ io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	pub := k.public.(*rsa.PublicKey)
	size := (pub.N.BitLen() + 7) / 8
	sessionKey := 0
	var oaep *rsa.OAEPOptions
	switch o := opts.(type) {
	case nil:
	case *rsa.PKCS1v15DecryptOptions:
		if o != nil {
			sessionKey = o.SessionKeyLen
		}
	case *rsa.OAEPOptions:
		if o == nil || !o.Hash.Available() || !mgfHash(o).Available() {
			return nil, fail(Algorithm)
		}
		oaep = o
	default:
		return nil, fail(Algorithm)
	}
	if n := len(k.gpg.opts.StandInSecret); sessionKey < 0 || sessionKey > size-11 || n > 0 && n < 16 {
		return nil, fail(Argument)
	}
	// Anyone can see that a ciphertext is not one for this key.
	if len(ciphertext) != size || !belowModulus(ciphertext, pub) {
		return nil, rsa.ErrDecryption
	}
	configured := k.gpg.opts.StandInSecret
	standIn := func(secret []byte) ([]byte, error) { return standin.Key(secret, pub, ciphertext, sessionKey) }
	em, unpadded, err := k.raw(ciphertext)
	if err != nil {
		// A card refuses a ciphertext with wrong padding.
		var e *Error
		if sessionKey > 0 && len(configured) != 0 && !errors.Is(err, errs.ErrKeyUnavailable) && errors.As(err, &e) && e.Reason == Refused {
			return standIn(configured)
		}
		return nil, err
	}
	defer clear(em)
	if unpadded {
		switch {
		case oaep != nil:
			return nil, rsa.ErrDecryption
		case sessionKey == 0 || len(em) == sessionKey:
			return append([]byte(nil), em...), nil
		case len(configured) != 0:
			return standIn(configured)
		}
		return nil, rsa.ErrDecryption
	}
	if oaep != nil {
		return unpadOAEP(em, oaep)
	}
	var other []byte
	if sessionKey > 0 {
		// Whether or not the padding is right, so that its cost tells nothing.
		secret, err := k.standInSecret()
		var e *Error
		switch {
		case err == nil:
			if other, err = standIn(secret); err != nil {
				return nil, err
			}
		case !errors.As(err, &e) || e.Reason != Refused:
			// The ciphertext has been decrypted by now, so this failure is
			// part of that operation, wherever it happened.
			return nil, errs.Attempted(err)
		}
	}
	return unpadPKCS1(em, other)
}

// unpadPKCS1 removes the padding of RFC 8017 7.2.2. With a stand-in it takes
// the same steps whatever em holds.
func unpadPKCS1(em, standIn []byte) ([]byte, error) {
	valid := subtle.ConstantTimeByteEq(em[0], 0) & subtle.ConstantTimeByteEq(em[1], 2)
	looking, at := 1, 0
	for i := 2; i < len(em); i++ {
		zero := subtle.ConstantTimeByteEq(em[i], 0)
		at = subtle.ConstantTimeSelect(looking&zero, i, at)
		looking &^= zero
	}
	// At least eight non-zero octets of padding.
	valid &= (1 - looking) & subtle.ConstantTimeLessOrEq(10, at)
	if standIn != nil {
		valid &= subtle.ConstantTimeEq(int32(len(em)-at-1), int32(len(standIn)))
		out := append([]byte(nil), standIn...)
		subtle.ConstantTimeCopy(valid, out, em[len(em)-len(out):])
		return out, nil
	}
	if valid != 1 {
		return nil, rsa.ErrDecryption
	}
	return append([]byte(nil), em[at+1:]...), nil
}

func mgf1XOR(out, seed []byte, h crypto.Hash) {
	d := h.New()
	for i := 0; len(out) > 0; i++ {
		d.Reset()
		d.Write(seed)
		d.Write([]byte{byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)})
		block := d.Sum(nil)
		n := subtle.XORBytes(out, out, block)
		out = out[n:]
	}
}

// unpadOAEP removes the padding of RFC 8017 7.1.2 from em, which it changes.
func unpadOAEP(em []byte, o *rsa.OAEPOptions) ([]byte, error) {
	n := o.Hash.Size()
	if len(em) < 2*n+2 {
		return nil, rsa.ErrDecryption
	}
	mgf := mgfHash(o)
	seed, db := em[1:1+n], em[1+n:]
	mgf1XOR(seed, db, mgf)
	mgf1XOR(db, seed, mgf)
	d := o.Hash.New()
	d.Write(o.Label)
	valid := subtle.ConstantTimeByteEq(em[0], 0) & subtle.ConstantTimeCompare(db[:n], d.Sum(nil))
	looking, at, stray := 1, 0, 0
	for i := n; i < len(db); i++ {
		zero := subtle.ConstantTimeByteEq(db[i], 0)
		one := subtle.ConstantTimeByteEq(db[i], 1)
		at = subtle.ConstantTimeSelect(looking&one, i, at)
		stray |= looking &^ zero &^ one
		looking &^= one
	}
	valid &= (1 - looking) & (1 - stray)
	if valid != 1 {
		return nil, rsa.ErrDecryption
	}
	return append([]byte(nil), db[at+1:]...), nil
}

// belowModulus compares public values.
func belowModulus(c []byte, pub *rsa.PublicKey) bool {
	n := pub.N.Bytes()
	return len(c) == len(n) && string(c) < string(n)
}

// GPGECKey is an ECDSA and ECDH key held by a gpg-agent, on a NIST or
// Brainpool curve: a crypto.Signer and a onecrypto.KeyAgreer. Which of the two
// the key was meant for is for whoever published it to say.
type GPGECKey struct{ gpgKey }

// Supports reports whether the key can sign with opts.
func (k *GPGECKey) Supports(opts crypto.SignerOpts) bool {
	return opts != nil && gcryHash(opts.HashFunc()) != 0
}

// Sign signs digest and returns the signature in DER. random is not used.
func (k *GPGECKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if !k.Supports(opts) {
		return nil, fail(Algorithm)
	}
	h := opts.HashFunc()
	if len(digest) != h.Size() {
		return nil, fail(Argument)
	}
	v, err := k.pksign(h, digest, "ecdsa")
	if err != nil {
		return nil, err
	}
	r, ok1 := v.value("r")
	s, ok2 := v.value("s")
	if !ok1 || !ok2 || len(r) > 100 || len(s) > 100 {
		return nil, fail(Protocol)
	}
	sig := sigcheck.DER(r, s)
	if !sigcheck.Verify(k.public, digest, sig, opts) {
		return nil, fail(BadSignature)
	}
	return sig, nil
}

// SharedSecret returns the x-coordinate of the product of the key and point, an
// uncompressed point of its curve.
func (k *GPGECKey) SharedSecret(point []byte) ([]byte, error) {
	size := 0
	switch pub := k.public.(type) {
	case *ecdsa.PublicKey:
		p, err := pub.ECDH()
		if err != nil {
			return nil, fail(Algorithm)
		}
		if _, err := p.Curve().NewPublicKey(point); err != nil {
			return nil, &Error{Reason: Argument, Err: err}
		}
		size = (len(p.Bytes()) - 1) / 2
	case *brainpool.PublicKey:
		if _, err := brainpool.NewPublicKey(pub.Curve(), point); err != nil {
			return nil, &Error{Reason: Argument, Err: err}
		}
		size = (len(pub.Bytes()) - 1) / 2
	}
	v, _, err := k.decrypt(encValue("ecdh", "e", point))
	if err != nil {
		return nil, err
	}
	defer clear(v)
	// The agent returns the whole point.
	if len(v) != 2*size+1 || v[0] != 4 {
		return nil, fail(Protocol)
	}
	return append([]byte(nil), v[1:1+size]...), nil
}

// GPGEdKey is an Ed25519 or Ed448 key held by a gpg-agent: a crypto.Signer of
// messages. An agent takes a message of at most 2048 bytes and offers no
// context and no prehashed form.
type GPGEdKey struct{ gpgKey }

// The most a gpg-agent reads of a message to sign.
const maxEdMessage = 2048

// Supports reports whether the key can sign with opts.
func (k *GPGEdKey) Supports(opts crypto.SignerOpts) bool {
	switch o := opts.(type) {
	case *ed25519.Options:
		_, ok := k.public.(ed25519.PublicKey)
		return ok && o.Hash == 0 && o.Context == ""
	case *ed448.Options:
		_, ok := k.public.(ed448.PublicKey)
		return ok && !o.Prehashed && o.Context == ""
	}
	return opts != nil && opts.HashFunc() == 0
}

// Sign signs message. random is not used.
func (k *GPGEdKey) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if !k.Supports(opts) {
		return nil, fail(Algorithm)
	}
	if len(message) > maxEdMessage {
		return nil, fail(Limit)
	}
	v, err := k.pksign(0, message, "eddsa")
	if err != nil {
		return nil, err
	}
	half := 32
	if _, ok := k.public.(ed448.PublicKey); ok {
		half = 57
	}
	r, ok1 := v.value("r")
	s, ok2 := v.value("s")
	if !ok1 || !ok2 || len(r) > half || len(s) > half {
		return nil, fail(Protocol)
	}
	// These are octet strings; an agent that trims them as numbers trims the
	// front.
	sig := make([]byte, 2*half)
	copy(sig[half-len(r):half], r)
	copy(sig[2*half-len(s):], s)
	if !sigcheck.Verify(k.public, message, sig, opts) {
		return nil, fail(BadSignature)
	}
	return sig, nil
}

// GPGXKey is an X25519 or X448 key held by a gpg-agent: a onecrypto.KeyAgreer.
type GPGXKey struct{ gpgKey }

// SharedSecret returns the shared u-coordinate, refusing an all-zero one
// (RFC 7748 6).
func (k *GPGXKey) SharedSecret(u []byte) ([]byte, error) {
	size, send := 56, u
	if _, ok := k.public.(*ecdh.PublicKey); ok {
		size = 32
		send = append([]byte{0x40}, u...)
	} else if _, ok := k.public.(*x448.PublicKey); !ok {
		return nil, fail(Algorithm)
	}
	if len(u) != size {
		return nil, fail(Argument)
	}
	v, _, err := k.decrypt(encValue("ecdh", "e", send))
	if err != nil {
		return nil, err
	}
	defer clear(v)
	got := v
	if len(got) == size+1 && got[0] == 0x40 {
		got = got[1:]
	}
	if len(got) != size {
		return nil, fail(Protocol)
	}
	if subtle.ConstantTimeCompare(got, make([]byte, size)) == 1 {
		return nil, fail(Argument)
	}
	return append([]byte(nil), got...), nil
}

func mgfHash(o *rsa.OAEPOptions) crypto.Hash {
	if o.MGFHash != 0 {
		return o.MGFHash
	}
	return o.Hash
}
