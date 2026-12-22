package cms

import (
	"bytes"
	"crypto"
	"slices"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/policy"
)

// Countersign adds a countersignature (RFC 5652 11.4) by signer over the
// signature of the signer with the given index in msg, and returns the new
// message. It does not verify msg.
//
// The countersignature is an unsigned attribute, so everything already signed
// stays as it was. The options Policy, SigningTime, NoSigningTime,
// Certificates, CRLs, NoCertificates and Rand apply; Detached and ContentType
// have no meaning here. The signer's certificate and chain are added to the
// certificates of the message.
//
// The result is DER when msg is. Signer infos are a SET, ordered by their
// encoding, so the countersigned signer may move to another index.
func Countersign(msg []byte, index int, signer Signer, opts *SignOptions) ([]byte, error) {
	var o SignOptions
	if opts != nil {
		o = *opts
	}
	var limits policy.Limits
	if o.Policy != nil {
		limits = o.Policy.Limits
	}
	limits = limits.WithDefaults()
	sd, err := ParseSignedData(msg, limits)
	if err != nil {
		return nil, err
	}
	if index < 0 || index >= len(sd.Signers) {
		return nil, malformed("call: the message has no signer with this index")
	}

	s, err := planSigner(signer, o.Policy, true)
	if err != nil {
		return nil, err
	}
	p := &plan{}
	p.setOptions(o)
	certificates, crls, err := carried([]Signer{signer}, o)
	if err != nil {
		return nil, err
	}

	target := sd.Signers[index].Signature
	h := s.scheme.hash.New()
	h.Write(target)
	digests := map[crypto.Hash][]byte{s.scheme.hash: h.Sum(nil)}
	if !s.bare {
		if s.signedAttributes, err = p.attributes(s, nil, digests[s.scheme.hash]); err != nil {
			return nil, err
		}
	}
	signature, err := s.signWith(signer.Key, p.random, s.toBeSigned(target, digests))
	if err != nil {
		return nil, err
	}
	var b der.Builder
	s.signerInfo(&b, signature)
	counter, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	return addCountersignature(msg, index, counter, certificates, crls, limits)
}

// addCountersignature rebuilds a message that ParseSignedData accepted.
// Everything it does not add to keeps its received octets.
func addCountersignature(msg []byte, index int, counter []byte, certificates, crls [][]byte, limits policy.Limits) ([]byte, error) {
	_, inner, err := parseContentInfo(msg, limits)
	if err != nil {
		return nil, err
	}
	f, err := inner.Children()
	if err != nil {
		return nil, err
	}
	signers, err := f[len(f)-1].Children()
	if err != nil {
		return nil, err
	}
	target, err := signers[index].Children()
	if err != nil {
		return nil, err
	}

	var unsigned []der.Element
	if last := target[len(target)-1]; last.IsContext(1) {
		if unsigned, err = last.Children(); err != nil {
			return nil, err
		}
		if len(unsigned) >= limits.MaxAttributes {
			return nil, limited("attribute count")
		}
		target = target[:len(target)-1]
	}
	var replaced der.Builder
	replaced.Sequence(func(b *der.Builder) {
		for _, e := range target {
			b.Raw(e.Raw)
		}
		b.SetOf(der.ClassContext, 1, func(b *der.Builder) {
			for _, e := range unsigned {
				b.Raw(e.Raw)
			}
			attributeSet(b, Attribute{Type: OIDAttributeCountersignature, Values: [][]byte{counter}})
		})
	})
	changed, err := replaced.Bytes()
	if err != nil {
		return nil, err
	}

	// merged returns the members of the [tag] field, if there is one, with
	// more added.
	rest := f[3 : len(f)-1]
	merged := func(tag uint32, more [][]byte) ([][]byte, error) {
		var out [][]byte
		for _, e := range rest {
			if e.IsContext(tag) {
				items, err := e.Children()
				if err != nil {
					return nil, err
				}
				for _, i := range items {
					out = append(out, i.Raw)
				}
			}
		}
		for _, m := range more {
			if !slices.ContainsFunc(out, func(o []byte) bool { return bytes.Equal(o, m) }) {
				out = append(out, m)
			}
		}
		return out, nil
	}
	var lists [2][][]byte
	for tag, more := range [][][]byte{certificates, crls} {
		if lists[tag], err = merged(uint32(tag), more); err != nil {
			return nil, err
		}
	}

	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.OID(OIDSignedData)
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				for _, e := range f[:3] {
					b.Raw(e.Raw)
				}
				for tag, list := range lists {
					if len(list) > 0 {
						b.SetOf(der.ClassContext, uint32(tag), func(b *der.Builder) {
							for _, i := range list {
								b.Raw(i)
							}
						})
					}
				}
				b.Set(func(b *der.Builder) {
					for i, e := range signers {
						if i == index {
							b.Raw(changed)
						} else {
							b.Raw(e.Raw)
						}
					}
				})
			})
		})
	})
	return b.Bytes()
}
