package ocsp

import (
	"crypto"
	"crypto/rand"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/msgsign"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

type kind int

const (
	kindRequest kind = iota + 1
	kindResponse
)

// Prepared is a message waiting for its signature: sign ToSign with the
// options of SignerOpts and pass the signature to Complete. It serialises
// with MarshalBinary and holds no secret.
type Prepared struct {
	kind         kind
	state        *pkix.Prepared
	certificates [][]byte
}

// Message returns the octets the signature covers.
func (p *Prepared) Message() []byte { return p.state.Message() }

// ToSign returns what a crypto.Signer is given: the digest of the message, or
// for Ed25519 and Ed448 the message.
func (p *Prepared) ToSign() []byte { return p.state.ToSign() }

// SignerOpts returns the options a crypto.Signer is given.
func (p *Prepared) SignerOpts() crypto.SignerOpts { return p.state.SignerOpts() }

func prepare(k kind, tbs []byte, key pkix.PublicKeyInfo, certificates []*pkix.Certificate, o *pkix.SignatureOptions) (*Prepared, error) {
	state, err := pkix.PrepareMessage(tbs, key, o)
	if err != nil {
		return nil, err
	}
	p := &Prepared{kind: k, state: state}
	for _, c := range certificates {
		if c != nil {
			p.certificates = append(p.certificates, c.Raw)
		}
	}
	return p, nil
}

func (p *Prepared) signWith(signer crypto.Signer) ([]byte, error) {
	if signer == nil {
		return nil, errs.New(errs.ErrWrongKey, "ocsp: no signer")
	}
	signature, err := msgsign.Sign(signer, rand.Reader, p.Message(), p.ToSign(), p.SignerOpts())
	if err != nil {
		return nil, errs.Wrap(errs.ErrWrongKey, "ocsp: the signer failed", err)
	}
	return p.Complete(signature)
}

// Complete checks the signature and returns the message. A signature that does
// not verify under the prepared key is refused.
func (p *Prepared) Complete(signature []byte) ([]byte, error) {
	algorithm, err := p.state.CompleteMessage(signature)
	if err != nil {
		return nil, err
	}
	certificates := func(b *der.Builder) {
		if len(p.certificates) == 0 {
			return
		}
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				for _, c := range p.certificates {
					b.Raw(c)
				}
			})
		})
	}
	signed := func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.OID(algorithm.Algorithm)
			b.Raw(algorithm.Parameters)
		})
		b.BitString(signature)
		certificates(b)
	}
	var b der.Builder
	if p.kind == kindRequest {
		b.Sequence(func(b *der.Builder) {
			b.Raw(p.state.Message())
			b.Explicit(0, func(b *der.Builder) { b.Sequence(signed) })
		})
		return b.Bytes()
	}
	b.Sequence(func(b *der.Builder) {
		b.Raw(p.state.Message())
		signed(b)
	})
	basic, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	var out der.Builder
	out.Sequence(func(b *der.Builder) {
		// responseStatus successful (RFC 6960 4.2.1).
		b.Primitive(der.ClassUniversal, der.TagEnumerated, []byte{0})
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.OID(oidBasic)
				b.OctetString(basic)
			})
		})
	})
	return out.Bytes()
}

// MarshalBinary encodes the state.
func (p *Prepared) MarshalBinary() ([]byte, error) {
	state, err := p.state.MarshalBinary()
	if err != nil {
		return nil, err
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Int64(1)
		b.Int64(int64(p.kind))
		b.OctetString(state)
		b.Sequence(func(b *der.Builder) {
			for _, c := range p.certificates {
				b.Raw(c)
			}
		})
	})
	return b.Bytes()
}

// ParsePrepared reads a state written by MarshalBinary. Whoever can change a
// state can change what gets signed, so keep it from others. A zero field of
// limits means its default.
func ParsePrepared(data []byte, limits policy.Limits) (*Prepared, error) {
	bad := errs.New(errs.ErrFormat, "ocsp: malformed prepared state")
	size, depth, elements := 1<<20, 32, 10000
	if limits.MaxMessageOverhead > 0 {
		size = limits.MaxMessageOverhead
	}
	if limits.MaxDepth > 0 {
		depth = limits.MaxDepth
	}
	if limits.MaxElements > 0 {
		elements = limits.MaxElements
	}
	if len(data) > size {
		return nil, errs.New(errs.ErrLimit, "ocsp: prepared state too large")
	}
	e, err := der.Options{MaxDepth: depth, MaxElements: elements}.Decode(data)
	if err != nil || !e.IsUniversal(der.TagSequence) {
		return nil, bad
	}
	f, err := e.Children()
	if err != nil || len(f) != 4 {
		return nil, bad
	}
	version, err := f[0].Int64()
	if err != nil || version != 1 {
		return nil, bad
	}
	k, err := f[1].Int64()
	if err != nil || k != int64(kindRequest) && k != int64(kindResponse) || !f[2].IsUniversal(der.TagOctetString) {
		return nil, bad
	}
	inner, err := f[2].OctetString()
	if err != nil {
		return nil, bad
	}
	p := &Prepared{kind: kind(k)}
	if p.state, err = pkix.ParsePrepared(inner); err != nil {
		return nil, err
	}
	certificates, err := f[3].Children()
	if err != nil {
		return nil, bad
	}
	for _, c := range certificates {
		p.certificates = append(p.certificates, c.Raw)
	}
	return p, nil
}
