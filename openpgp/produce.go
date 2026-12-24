package openpgp

// Making signatures.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"hash"
	"io"
	"math/big"
	"math/bits"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/msgsign"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/slhdsa"
)

var errLibrePGPKey = errs.New(errs.ErrPolicy, "openpgp: a version 5 key writes LibrePGP, which has to be asked for")

// newMPI encodes an unsigned big-endian integer (RFC 9580 3.2).
func newMPI(b []byte) packet.MPI {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	n := 0
	if len(b) > 0 {
		n = 8*(len(b)-1) + bits.Len8(b[0])
	}
	return packet.MPI{Bits: uint16(n), Bytes: b}
}

func appendMPI(dst, b []byte) []byte {
	m := newMPI(b)
	return append(append(dst, byte(m.Bits>>8), byte(m.Bits)), m.Bytes...)
}

// newSignature starts a signature of a key: the version follows the key's
// (RFC 9580 5.2), with the creation time and the issuer set and, for version
// 6, a fresh salt. extra are further hashed subpackets.
func newSignature(key *packet.PublicKey, typ packet.SignatureType, h packet.HashAlgorithm, at time.Time, random io.Reader, extra ...packet.Subpacket) (*packet.Signature, error) {
	info, ok := hashFor(h)
	if !ok {
		return nil, unsupported("this digest algorithm")
	}
	if key.Version < 4 {
		return nil, unsupported("signing with a version 3 key")
	}
	s := &packet.Signature{Version: key.Version, Type: typ, Algorithm: key.Algorithm, Hash: h}
	t := at.Unix()
	if t < 0 || t > 1<<32-1 {
		return nil, malformed("call: the time cannot be written")
	}
	fingerprint := key.Fingerprint()
	s.Hashed = append([]packet.Subpacket{
		{Type: packet.SubCreationTime, Critical: true, Data: be32(uint32(t))},
		{Type: packet.SubIssuerFingerprint, Data: append([]byte{key.Version}, fingerprint...)},
	}, extra...)
	// RFC 9580 5.2.3.12: not in version 6 signatures.
	if key.Version == 4 {
		id := key.KeyID()
		s.Unhashed = []packet.Subpacket{{Type: packet.SubIssuerKeyID, Data: id[:]}}
	}
	if key.Version == 6 {
		s.Salt = make([]byte, info.salt)
		if _, err := io.ReadFull(random, s.Salt); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func be32(v uint32) []byte { return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }

// signatureValue signs the digest and sets the value of s. It does not check
// the signer's answer: see signing.sign for which answers are verified before
// they are written.
// message is what digest is the digest of, for a key that signs whole
// messages, or nil when it was not kept.
func signatureValue(key *packet.PublicKey, s *packet.Signature, signer crypto.Signer, message, digest []byte, random io.Reader) error {
	info, ok := hashFor(s.Hash)
	if !ok {
		return unsupported("this digest algorithm")
	}
	// EdDSA signs the digest as a message.
	opts := info.id
	if key.Algorithm == packet.EdDSALegacy || key.Algorithm == packet.Ed25519 || key.Algorithm == packet.Ed448 ||
		// RFC 9980 5.2.2 and 6.1.2: ML-DSA and SLH-DSA sign it the same way.
		isPostQuantum(key.Algorithm) {
		opts = crypto.Hash(0)
	}
	value, err := msgsign.Sign(signer, random, message, digest, opts)
	if err != nil {
		if message == nil && msgsign.Whole(signer) && opts.HashFunc() != 0 {
			return errs.Wrap(errs.ErrLimit, "openpgp: too much data to hold for a key that signs whole messages", err)
		}
		return errs.Wrap(errs.ErrWrongKey, "openpgp: signing failed", err)
	}
	return setSignatureValue(key, s, value)
}

// setSignatureValue encodes the answer of a crypto.Signer in s.
func setSignatureValue(key *packet.PublicKey, s *packet.Signature, value []byte) error {
	bad := func() error { return errs.New(errs.ErrTampered, "openpgp: the signature value is not one of the key") }
	s.MPIs, s.Raw = nil, nil
	switch key.Algorithm {
	case packet.RSA, packet.RSASignOnly:
		s.MPIs = []packet.MPI{newMPI(value)}
	case packet.ECDSA:
		var rs struct{ R, S *big.Int }
		if rest, err := asn1.Unmarshal(value, &rs); err != nil || len(rest) != 0 || rs.R.Sign() <= 0 || rs.S.Sign() <= 0 {
			return bad()
		}
		s.MPIs = []packet.MPI{newMPI(rs.R.Bytes()), newMPI(rs.S.Bytes())}
	case packet.EdDSALegacy:
		if len(value) != ed25519.SignatureSize {
			return bad()
		}
		s.MPIs = []packet.MPI{newMPI(value[:32]), newMPI(value[32:])}
	case packet.Ed25519, packet.Ed448, packet.MLDSA65Ed25519, packet.MLDSA87Ed448, packet.SLHDSASHAKE128s,
		packet.SLHDSASHAKE128f, packet.SLHDSASHAKE256s:
		s.Raw = slices.Clone(value)
	default:
		return unsupported("signing with this algorithm")
	}
	return nil
}

// writableKey reports whether new signatures may be made with the key.
func writableKey(k *packet.PublicKey, p *policy.Policy, at time.Time) (crypto.PublicKey, error) {
	switch k.Algorithm {
	case packet.RSA, packet.RSASignOnly, packet.ECDSA, packet.Ed25519, packet.Ed448,
		packet.MLDSA65Ed25519, packet.MLDSA87Ed448, packet.SLHDSASHAKE128s, packet.SLHDSASHAKE128f,
		packet.SLHDSASHAKE256s:
	case packet.EdDSALegacy:
		// RFC 9580 9.1: not in version 6 keys. Ed448 under it is LibrePGP.
		if k.Version >= 6 {
			return nil, unsupported("this signature algorithm in this key version")
		}
	case packet.DSA:
		return nil, errs.New(errs.ErrPolicy, "openpgp: DSA signatures are read, never made")
	default:
		return nil, unsupported("signing with this algorithm")
	}
	pub, err := publicKey(k)
	if err != nil {
		return nil, err
	}
	return pub, checkKey(p, pub, policy.UseSign, at).Err()
}

// minDigestSize is the shortest digest a new signature of the key may use
// (RFC 9580 5.2.3.2 to 5.2.3.5).
func minDigestSize(pub crypto.PublicKey) int {
	h := defaultDigest(pub)
	return h.Size()
}

// writeHash returns the identifier of a digest new signatures may use.
func writeHash(h crypto.Hash) (packet.HashAlgorithm, policy.Algorithm, error) {
	switch h {
	case crypto.SHA256:
		return packet.SHA256, policy.SHA256, nil
	case crypto.SHA384:
		return packet.SHA384, policy.SHA384, nil
	case crypto.SHA512:
		return packet.SHA512, policy.SHA512, nil
	case crypto.SHA3_256:
		return packet.SHA3_256, policy.SHA3_256, nil
	case crypto.SHA3_512:
		return packet.SHA3_512, policy.SHA3_512, nil
	}
	return 0, "", errs.New(errs.ErrPolicy, "openpgp: this digest is never written")
}

// signing is one signer of new data, resolved.
type signing struct {
	// built says that signer was made here from the certificate's own secret.
	built  bool
	key    *Key
	hash   crypto.Hash
	id     packet.HashAlgorithm
	signer crypto.Signer // nil when the signature is made elsewhere
}

// signingKey resolves the key of a signer and the digest its signature uses.
func signingKey(s Signer, at time.Time, p *policy.Policy, revokers Keyring) (*signing, error) {
	if s.Certificate == nil {
		return nil, malformed("signer: no certificate")
	}
	if s.Subkey != nil && s.Subkey.cert != s.Certificate {
		return nil, malformed("signer: the key is not of the certificate")
	}
	// Copies of the certificate among the others given count with it.
	full, err := together(s.Certificate, revokers)
	if err != nil {
		return nil, err
	}
	if full != s.Certificate {
		if s.Subkey != nil {
			if s.Subkey = full.same(s.Subkey); s.Subkey == nil {
				return nil, malformed("signer: the key is not of the certificate")
			}
		}
		s.Certificate = full
	}
	k := s.Subkey
	if k == nil {
		if k, err = s.Certificate.signingKey(at, p, revokers); err != nil {
			return nil, err
		}
	} else {
		j := s.Certificate.judge(at, at, p)
		j.revokers = revokers
		if state := j.state(k); !state.Valid || state.Usage&UsageSign == 0 {
			if state.LimitReached {
				return nil, errs.Wrap(errs.ErrLimit, "openpgp: too many signatures to check", errNoSigningKey)
			}
			return nil, errNoSigningKey
		}
	}
	pub, err := writableKey(k.Public, p, at)
	if err != nil {
		return nil, err
	}
	h := s.Hash
	if h == 0 {
		h = defaultDigest(pub)
	}
	id, name, err := writeHash(h)
	if err != nil {
		return nil, err
	}
	if err := p.Check(name, policy.UseSign, at).Err(); err != nil {
		return nil, err
	}
	// RSA takes any of them; the others a digest of their strength.
	if _, isRSA := pub.(*rsa.PublicKey); !isRSA && h.Size() < minDigestSize(pub) {
		return nil, errs.New(errs.ErrPolicy, "openpgp: the digest is too short for the key")
	}
	return &signing{key: k, hash: h, id: id}, nil
}

// recipientDigest is the first SHA-2 digest the first recipient lists that
// every recipient lists and that is strong enough for the signing key, or the
// default of the key (RFC 9580 5.2.3.16).
func recipientDigest(s *signing, list []*recipient, p *policy.Policy, at time.Time) (crypto.Hash, packet.HashAlgorithm) {
	pub, err := publicKey(s.key.Public)
	if err != nil || len(list) == 0 {
		return s.hash, s.id
	}
	for _, id := range list[0].hashes {
		switch a := packet.HashAlgorithm(id); a {
		case packet.SHA256, packet.SHA384, packet.SHA512:
			h, _ := hashFor(a)
			if h.id.Size() >= minDigestSize(pub) && p.Check(h.name, policy.UseSign, at).Err() == nil &&
				!slices.ContainsFunc(list, func(r *recipient) bool { return !slices.Contains(r.hashes, id) }) {
				return h.id, a
			}
		}
	}
	return s.hash, s.id
}

// preferences returns the values of the subpackets of the self-signature that
// describes the certificate, judging it once. A value is nil when there is
// none.
func (c *Certificate) preferences(at time.Time, p *policy.Policy) func(packet.SubpacketType) []byte {
	state, binding := c.judge(at, at, p).primary()
	return func(t packet.SubpacketType) []byte {
		if !state.Valid {
			return nil
		}
		s := binding.from(c.Primary.Public.Version, t)
		if s == nil {
			return nil
		}
		v, _ := s.HashedSubpacket(t)
		return v
	}
}

// private returns the signer of the key: the caller's, which has to match the
// key, or the certificate's own secret data.
func (s *signing) private(external crypto.Signer, u *unlocker) error {
	if external != nil {
		pub, err := publicKey(s.key.Public)
		if err != nil {
			return err
		}
		if k, ok := pub.(interface{ Equal(crypto.PublicKey) bool }); !ok || !k.Equal(external.Public()) {
			return errs.New(errs.ErrWrongKey, "openpgp: the private key does not belong to the signing key")
		}
		s.signer = external
		return nil
	}
	priv, err := u.private(s.key)
	if err != nil {
		return err
	}
	var ok bool
	if s.signer, ok = priv.(crypto.Signer); !ok {
		return errs.New(errs.ErrWrongKey, "openpgp: the key cannot sign")
	}
	s.built = true
	switch priv.(type) {
	case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey, ed448.PrivateKey, *brainpool.PrivateKey,
		*pqSigningKey, *slhdsa.PrivateKey:
		return nil
	}
	return errs.New(errs.ErrWrongKey, "openpgp: the key cannot sign")
}

// signOptions are SignOptions with the defaults filled in.
func signOptions(opts *SignOptions) SignOptions {
	var o SignOptions
	if opts != nil {
		o = *opts
	}
	if o.Policy == nil {
		o.Policy = stdpolicy.Get()
	}
	if o.Time.IsZero() {
		o.Time = time.Now()
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	return o
}

// resolveSigners resolves every signer and its private key before anything is
// written.
func resolveSigners(signers []Signer, o *SignOptions, needKeys bool) ([]*signing, error) {
	if len(signers) == 0 {
		return nil, malformed("signer list: empty")
	}
	if len(signers) > maxSigners {
		return nil, limited("signer count")
	}
	u := newUnlocker(o.Passphrase, &budget{})
	// The certificate of one signer may be a copy of another's.
	revokers := o.Revokers
	if len(signers) > 1 {
		revokers = slices.Clip(revokers)
		for _, s := range signers {
			if s.Certificate != nil {
				revokers = append(revokers, s.Certificate)
			}
		}
	}
	var out []*signing
	for _, signer := range signers {
		s, err := signingKey(signer, o.Time, o.Policy, revokers)
		if err != nil {
			return nil, err
		}
		if s.key.Public.Version == 5 && !o.LibrePGP {
			return nil, errLibrePGPKey
		}
		if needKeys {
			if err := s.private(signer.Key, u); err != nil {
				return nil, err
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// maxSigners bounds the signatures of one call.
const maxSigners = 64

// maxWholeMessage bounds the data kept for a key that signs whole messages.
const maxWholeMessage = 16 << 20

// recorder is a digest that keeps what it hashed.
type recorder struct {
	hash.Hash
	message []byte
	over    bool
}

func (r *recorder) Write(p []byte) (int, error) {
	if !r.over {
		if len(p) > maxWholeMessage-len(r.message) {
			r.message, r.over = nil, true
		} else {
			r.message = append(r.message, p...)
		}
	}
	return r.Hash.Write(p)
}

// digest is newDigest for a signature that s is about to make. A key that signs
// whole messages is given what was hashed, so that is kept for it.
func (s *signing) digest(sig *packet.Signature) (hash.Hash, error) {
	h, err := newDigest(sig)
	if err != nil || s.signer == nil || !msgsign.Whole(s.signer) {
		return h, err
	}
	r := &recorder{Hash: h, message: []byte{}}
	// newDigest has hashed the salt of a version 6 signature already.
	if sig.Version == 6 {
		r.message = append(r.message, sig.Salt...)
	}
	return r, nil
}

// sign completes sig, whose digest state holds the signed data, and verifies
// the result under the public key before it is used: a fault or a signer that
// answers wrongly must not release anything. A standard library key built here
// from the certificate's own secret is known to fit the public key, so for it
// only the key's use is judged.
func (s *signing) sign(o *SignOptions, sig *packet.Signature, h hash.Hash, digest []byte) error {
	var message []byte
	if r, ok := h.(*recorder); ok {
		message = r.message
	}
	sig.HashPrefix = [2]byte{digest[0], digest[1]}
	if err := signatureValue(s.key.Public, sig, s.signer, message, digest, o.Rand); err != nil {
		return err
	}
	switch s.signer.(type) {
	case ed25519.PrivateKey, *ecdsa.PrivateKey, *rsa.PrivateKey:
		if s.built {
			_, _, err := checkUse(s.key.Public, sig, o.Policy, o.Time)
			return err
		}
	}
	return checkPrefix(s.key.Public, sig, digest, o.Policy, o.Time)
}

func timeOf(t uint32) time.Time { return time.Unix(int64(t), 0) }
