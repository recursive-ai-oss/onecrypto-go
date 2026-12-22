package cms

import (
	"crypto"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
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
	// Whoever wrote msg chose these octets: signed as they are, a set of
	// attributes would give them a signature over content of their choice.
	if s.bare {
		attrs := &attrSetDetector{}
		attrs.Write(target)
		if attrs.found() {
			return nil, errs.New(errs.ErrFormat, "cms: the signature to countersign is a set of signed attributes: it needs signed attributes")
		}
	}
	h := newHash(s.scheme.hash)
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
	return amend(msg, amendment{
		signer:       index,
		attributes:   []Attribute{{Type: OIDAttributeCountersignature, Values: [][]byte{counter}}},
		certificates: certificates, crls: crls,
	}, limits)
}
