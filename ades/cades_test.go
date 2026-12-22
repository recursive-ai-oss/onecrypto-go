package ades_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
)

func (p *pki) cms() cms.Signer {
	return cms.Signer{Key: p.signer.Key, Certificate: p.signer.Certificate}
}

func (p *pki) cadesOptions(level ades.Level) *ades.CAdESOptions {
	return &ades.CAdESOptions{Level: level, Timestamper: p.tsa, Validation: p.trust()}
}

func (p *pki) cadesSign(t testing.TB, data string, o *ades.CAdESOptions) []byte {
	out, err := ades.SignCAdES(context.Background(), []byte(data), p.cms(), o)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCAdESLevels(t *testing.T) {
	p := newPKI(t)
	for _, level := range []ades.Level{ades.LevelB, ades.LevelT, ades.LevelLT, ades.LevelLTA} {
		for _, detached := range []bool{false, true} {
			o := p.cadesOptions(level)
			o.Detached = detached
			message := p.cadesSign(t, invoice, o)
			var content *bytes.Reader
			var res *ades.CAdESResult
			var err error
			if detached {
				content = bytes.NewReader([]byte(invoice))
				res, err = ades.VerifyCAdES(message, content, p.trust())
			} else {
				res, err = ades.VerifyCAdES(message, nil, p.trust())
			}
			if err != nil || res.Signatures[0].Level != level {
				t.Fatal(level, detached, err, res.Signatures[0].Level)
			}
		}
	}
}

func TestCAdESNegative(t *testing.T) {
	p := newPKI(t)
	message := p.cadesSign(t, invoice, nil)
	o := &ades.CAdESOptions{Detached: true}
	detached := p.cadesSign(t, invoice, o)

	changed := bytes.Replace(message, []byte(invoice[:8]), []byte("XXXXXXXX"), 1)
	res, err := ades.VerifyCAdES(changed, nil, p.trust())
	if !errors.Is(err, onecrypto.ErrTampered) || res.Signatures[0].SubIndication != ades.HashFailure || res.Content != nil {
		t.Error("changed content:", err)
	}
	res, err = ades.VerifyCAdES(detached, bytes.NewReader([]byte("other")), p.trust())
	if !errors.Is(err, onecrypto.ErrTampered) {
		t.Error("other content:", err)
	}
	res, err = ades.VerifyCAdES(detached, nil, p.trust())
	if err == nil || res.Signatures[0].SubIndication != ades.SignedDataNotFound {
		t.Error("no content:", err)
	}
	if _, err = ades.VerifyCAdES(message, bytes.NewReader(nil), p.trust()); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("content for an attached signature:", err)
	}
	if _, err = ades.VerifyCAdES(message[:len(message)-1], nil, p.trust()); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("truncated:", err)
	}
	flipped := bytes.Clone(message)
	flipped[len(flipped)-1] ^= 1
	if _, err = ades.VerifyCAdES(flipped, nil, p.trust()); err == nil {
		t.Error("flipped signature accepted")
	}
	other := newPKI(t)
	res, err = ades.VerifyCAdES(message, nil, &ades.VerifyOptions{Roots: []*x509.Certificate{other.root}})
	if err == nil || res.Signatures[0].Indication != ades.Indeterminate {
		t.Error("other root:", err)
	}
}

// tlv encodes one DER value with a one-byte tag.
func tlv(tag byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	n := len(body)
	switch {
	case n < 128:
		return append([]byte{tag, byte(n)}, body...)
	case n < 256:
		return append([]byte{tag, 0x81, byte(n)}, body...)
	}
	return append([]byte{tag, 0x82, byte(n >> 8), byte(n)}, body...)
}

func parts(t *testing.T, data []byte) [][]byte {
	v, _, err := der.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	kids, err := v.Children()
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, k := range kids {
		out = append(out, k.Raw)
	}
	return out
}

// A copy of a SignerInfo with other signed attributes has the signature value
// of the genuine one, and must not share its verdict.
func TestCAdESForgedCopyOfSigner(t *testing.T) {
	p := newPKI(t)
	message := p.cadesSign(t, invoice, nil)
	outer := parts(t, message)
	signed := parts(t, parts(t, outer[1])[0])
	genuine := parts(t, signed[len(signed)-1])[0]

	// Put the signing time back to 2001.
	forged := bytes.Clone(genuine)
	i := bytes.Index(forged, []byte{0x17, 0x0d})
	if i < 0 {
		t.Fatal("no signing time")
	}
	copy(forged[i+2:], "01")

	signed[len(signed)-1] = tlv(0x31, forged, genuine)
	both := tlv(0x30, outer[0], tlv(0xa0, tlv(0x30, signed...)))
	res, err := ades.VerifyCAdES(both, nil, p.trust())
	if res == nil || len(res.Signatures) != 2 {
		t.Fatal(err)
	}
	if s := res.Signatures[0]; s.Indication != ades.TotalFailed || s.Integrity != ades.Failed || !s.SigningTime.IsZero() {
		t.Error("forged copy:", s.Indication, s.SubIndication, s.Integrity, s.SigningTime)
	}
	if s := res.Signatures[1]; s.Indication != ades.TotalPassed {
		t.Error("genuine:", s.Indication, s.SubIndication)
	}
	if !errors.Is(err, onecrypto.ErrTampered) || res.Content != nil {
		t.Error(err)
	}

	// Raising a message whose signers cannot be told apart is refused.
	_, err = ades.AugmentCAdES(context.Background(), both, ades.LevelT, &ades.AugmentOptions{Timestamper: p.tsa})
	if !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("augment:", err)
	}
}

func TestCAdESTwoSigners(t *testing.T) {
	p := newPKI(t)
	second, err := p.ca.IssueSigner("second@example.org")
	if err != nil {
		t.Fatal(err)
	}
	message, err := cms.SignBytes([]byte(invoice), []cms.Signer{p.cms(), {Key: second.PrivateKey, Certificate: certificate(t, second.Certificate)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	message, err = ades.AugmentCAdES(context.Background(), message, ades.LevelLT,
		&ades.AugmentOptions{Timestamper: p.tsa, Validation: *p.trust()})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ades.VerifyCAdES(message, nil, p.trust())
	if err != nil || !slices.ContainsFunc(res.Signatures, func(s *ades.CAdESSignature) bool { return s.Level == ades.LevelLT }) {
		t.Fatal(err)
	}
	o := p.trust()
	o.Limits.MaxSignatures = 1
	if _, err := ades.VerifyCAdES(message, nil, o); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error("limit:", err)
	}
}
