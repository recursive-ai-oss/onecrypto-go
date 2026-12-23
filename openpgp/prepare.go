package openpgp

// Two-phase signing: the signatures are made elsewhere or later.

import (
	"crypto"
	"encoding/binary"
	"io"
	"slices"

	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// ToBeSigned is what one signer of a [Prepared] signature has to sign.
type ToBeSigned struct {
	// Fingerprint names the signing key.
	Fingerprint []byte
	// Hash made Digest. RSA and ECDSA keys sign Digest as a digest of Hash;
	// Ed25519 and Ed448 keys sign it as their message.
	Hash   crypto.Hash
	Digest []byte
	opts   crypto.SignerOpts
}

// SignerOpts is what to give a crypto.Signer along with Digest.
func (t ToBeSigned) SignerOpts() crypto.SignerOpts {
	if t.opts == nil {
		return crypto.Hash(0)
	}
	return t.opts
}

// Prepared is a detached signature awaiting its signature values. It
// serializes with MarshalBinary and is read back with [ParsePrepared].
type Prepared struct {
	armor bool
	list  []prepared
}

type prepared struct {
	key    *packet.PublicKey
	sig    *packet.Signature // without its value
	digest []byte
}

// PrepareDetached is the first half of [SignDetached]: it reads src once and
// decides everything but the signature values, the signing time included. The
// signers need no private key.
func PrepareDetached(src io.Reader, signers []Signer, opts *SignOptions) (*Prepared, error) {
	o := signOptions(opts)
	list, err := resolveSigners(signers, &o, false)
	if err != nil {
		return nil, err
	}
	digests, err := detachedDigests(src, list, &o)
	if err != nil {
		return nil, err
	}
	p := &Prepared{armor: o.Armor}
	for i, d := range digests {
		digest, err := d.sum(nil)
		if err != nil {
			return nil, err
		}
		d.sig.HashPrefix = [2]byte{digest[0], digest[1]}
		p.list = append(p.list, prepared{list[i].key.Public, d.sig, digest})
	}
	return p, nil
}

// ToBeSigned returns what each signer has to sign, in the signers' order.
func (p *Prepared) ToBeSigned() []ToBeSigned {
	var out []ToBeSigned
	for _, s := range p.list {
		h, _ := hashFor(s.sig.Hash)
		opts := crypto.Hash(0)
		switch s.sig.Algorithm {
		case packet.RSA, packet.RSASignOnly, packet.DSA, packet.ECDSA:
			opts = h.id
		}
		out = append(out, ToBeSigned{Fingerprint: s.key.Fingerprint(), Hash: h.id, Digest: slices.Clone(s.digest), opts: opts})
	}
	return out
}

// Complete writes the signature, given for each signer what a crypto.Signer
// of its key returns for [Prepared.ToBeSigned]. Every one is verified under
// its key first, and nothing is written if one does not check.
func (p *Prepared) Complete(dst io.Writer, signatures [][]byte) error {
	if len(signatures) != len(p.list) {
		return malformed("call: one signature per signer is needed")
	}
	var out []byte
	legacy := slices.ContainsFunc(p.list, func(s prepared) bool { return s.key.Version < 6 })
	standard := stdpolicy.Get()
	for i, s := range p.list {
		sig := *s.sig
		if err := setSignatureValue(s.key, &sig, signatures[i]); err != nil {
			return err
		}
		t, _ := sig.CreationTime()
		if err := checkPrefix(s.key, &sig, s.digest, standard, timeOf(t)); err != nil {
			return err
		}
		var err error
		if out, err = packet.AppendPacket(out, &sig); err != nil {
			return err
		}
	}
	return armored(dst, p.armor, packet.ArmorSignature, legacy, func(w io.Writer) error {
		_, err := w.Write(out)
		return err
	})
}

const preparedVersion = 1

// MarshalBinary serializes the state. It holds no secrets, but whoever can
// alter it decides what is signed.
func (p *Prepared) MarshalBinary() ([]byte, error) {
	b := []byte{preparedVersion, 0, byte(len(p.list))}
	if p.armor {
		b[1] = 1
	}
	for _, s := range p.list {
		key, err := s.key.AppendBody(nil)
		if err != nil {
			return nil, err
		}
		sig := *s.sig
		// A placeholder, so that the packet can be encoded and read back.
		sig.MPIs, sig.Raw = nil, nil
		switch sig.Algorithm {
		case packet.Ed25519:
			sig.Raw = make([]byte, 64)
		case packet.Ed448:
			sig.Raw = make([]byte, 114)
		case packet.RSA, packet.RSASignOnly:
			sig.MPIs = []packet.MPI{newMPI([]byte{1})}
		default:
			sig.MPIs = []packet.MPI{newMPI([]byte{1}), newMPI([]byte{1})}
		}
		body, err := sig.AppendBody(nil)
		if err != nil {
			return nil, err
		}
		for _, f := range [][]byte{key, body, s.digest} {
			b = append(binary.BigEndian.AppendUint32(b, uint32(len(f))), f...)
		}
	}
	return b, nil
}

// ParsePrepared restores a state written by MarshalBinary. The state is not
// authenticated: keep it where nobody else can change it.
func ParsePrepared(data []byte) (*Prepared, error) {
	bad := malformed("prepared signature")
	if len(data) < 3 || len(data) > 1<<22 || data[0] != preparedVersion || data[1] > 1 || data[2] == 0 || data[2] > maxSigners {
		return nil, bad
	}
	out := Prepared{armor: data[1] == 1}
	count := int(data[2])
	data = data[3:]
	field := func() []byte {
		if len(data) < 4 {
			return nil
		}
		n := binary.BigEndian.Uint32(data)
		if uint64(n) > uint64(len(data)-4) {
			return nil
		}
		f := slices.Clone(data[4 : 4+n])
		data = data[4+n:]
		return f
	}
	for range count {
		key, body, digest := field(), field(), field()
		if key == nil || body == nil || digest == nil {
			return nil, bad
		}
		k, err := packet.Decode(packet.TagPublicKey, key, policy.Limits{})
		if err != nil {
			return nil, err
		}
		s, err := packet.Decode(packet.TagSignature, body, policy.Limits{})
		if err != nil {
			return nil, err
		}
		public, ok1 := k.(*packet.PublicKey)
		sig, ok2 := s.(*packet.Signature)
		if !ok1 || !ok2 {
			return nil, bad
		}
		h, ok := hashFor(sig.Hash)
		if !ok || len(digest) != h.id.Size() || sig.Algorithm != public.Algorithm {
			return nil, bad
		}
		if _, ok := sig.CreationTime(); !ok {
			return nil, bad
		}
		sig.MPIs, sig.Raw = nil, nil
		out.list = append(out.list, prepared{public, sig, digest})
	}
	if len(data) != 0 {
		return nil, bad
	}
	return &out, nil
}
