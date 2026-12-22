package cms_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	stdpkix "crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
)

// crafted describes a SignedData built field by field, so that the tests can
// break one rule at a time under a good signature.
type crafted struct {
	key          crypto.Signer
	certificates [][]byte
	serial       *big.Int
	issuer       []byte
	contentType  asn1.ObjectIdentifier
	content      []byte
	digestAlg    asn1.ObjectIdentifier
	sigAlg       []byte          // whole AlgorithmIdentifier
	attrs        []cms.Attribute // nil: no signed attributes
	pssSalt      int
	// wrap, when set, replaces the encoding of the signed attributes.
	wrap func(content []byte) []byte
}

func encode(f func(*der.Builder)) []byte {
	var b der.Builder
	f(&b)
	out, err := b.Bytes()
	if err != nil {
		panic(err)
	}
	return out
}

func algorithm(oid asn1.ObjectIdentifier, params ...[]byte) []byte {
	return encode(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.OID(oid)
			for _, p := range params {
				b.Raw(p)
			}
		})
	})
}

var (
	oidSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidRSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidPSS    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidECDSA  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidEd     = asn1.ObjectIdentifier{1, 3, 101, 112}
)

func attribute(t asn1.ObjectIdentifier, values ...[]byte) cms.Attribute {
	return cms.Attribute{Type: t, Values: values}
}

func oidValue(o asn1.ObjectIdentifier) []byte { return encode(func(b *der.Builder) { b.OID(o) }) }

func octets(v []byte) []byte { return encode(func(b *der.Builder) { b.OctetString(v) }) }

func newCrafted(t *testing.T, key crypto.Signer) *crafted {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      stdpkix.Name{CommonName: "crafted"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
		SubjectKeyId: []byte{1, 2, 3},
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("crafted content")
	sum := sha256.Sum256(content)
	return &crafted{
		key: key, certificates: [][]byte{raw}, serial: c.SerialNumber, issuer: c.RawIssuer,
		contentType: cms.OIDData, content: content, digestAlg: oidSHA256, sigAlg: algorithm(oidECDSA),
		attrs: []cms.Attribute{
			attribute(cms.OIDAttributeContentType, oidValue(cms.OIDData)),
			attribute(cms.OIDAttributeMessageDigest, octets(sum[:])),
		},
	}
}

func (c *crafted) build(t *testing.T) []byte {
	var attrs []byte
	if c.attrs != nil {
		var content []byte
		for _, a := range c.attrs {
			content = append(content, encode(func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.OID(a.Type)
					b.Set(func(b *der.Builder) {
						for _, v := range a.Values {
							b.Raw(v)
						}
					})
				})
			})...)
		}
		if c.wrap != nil {
			attrs = c.wrap(content)
		} else {
			attrs = append(der.AppendHeader(nil, der.ClassContext, 0, true, len(content)), content...)
		}
	}
	signed := c.content
	if attrs != nil {
		signed = append([]byte{0x31}, attrs[1:]...)
	}
	var signature []byte
	var err error
	switch k := c.key.(type) {
	case ed25519.PrivateKey:
		signature, err = k.Sign(rand.Reader, signed, crypto.Hash(0))
	default:
		h := crypto.SHA256
		switch {
		case c.digestAlg.Equal(oidSHA1):
			h = crypto.SHA1
		case c.digestAlg.Equal(oidSHA512):
			h = crypto.SHA512
		}
		w := h.New()
		w.Write(signed)
		var opts crypto.SignerOpts = h
		if c.pssSalt != 0 {
			opts = &rsa.PSSOptions{SaltLength: c.pssSalt, Hash: h}
		}
		signature, err = c.key.Sign(rand.Reader, w.Sum(nil), opts)
	}
	if err != nil {
		t.Fatal(err)
	}
	return encode(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.OID(cms.OIDSignedData)
			b.Explicit(0, func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.Int64(1)
					b.Set(func(b *der.Builder) { b.Raw(algorithm(c.digestAlg)) })
					b.Sequence(func(b *der.Builder) {
						b.OID(c.contentType)
						b.Explicit(0, func(b *der.Builder) { b.OctetString(c.content) })
					})
					if len(c.certificates) > 0 {
						b.Constructed(der.ClassContext, 0, func(b *der.Builder) {
							for _, raw := range c.certificates {
								b.Raw(raw)
							}
						})
					}
					b.Set(func(b *der.Builder) {
						b.Sequence(func(b *der.Builder) {
							b.Int64(1)
							b.Sequence(func(b *der.Builder) { b.Raw(c.issuer); b.BigInt(c.serial) })
							b.Raw(algorithm(c.digestAlg))
							b.Raw(attrs)
							b.Raw(c.sigAlg)
							b.OctetString(signature)
						})
					})
				})
			})
		})
	})
}

func TestCrafted(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	data := cms.OIDData
	pss := func(hash, mgf asn1.ObjectIdentifier, salt int64) []byte {
		return algorithm(oidPSS, encode(func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Explicit(0, func(b *der.Builder) { b.Raw(algorithm(hash)) })
				b.Explicit(1, func(b *der.Builder) { b.Raw(algorithm(oidMGF1, algorithm(mgf))) })
				b.Explicit(2, func(b *der.Builder) { b.Int64(salt) })
			})
		}))
	}
	protection := func(digest, signature asn1.ObjectIdentifier) cms.Attribute {
		return attribute(cms.OIDAttributeAlgorithmProtection, encode(func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Raw(algorithm(digest))
				b.Constructed(der.ClassContext, 1, func(b *der.Builder) { b.OID(signature) })
			})
		}))
	}
	ess := func(hash []byte) cms.Attribute {
		return attribute(cms.OIDAttributeSigningCertificate, encode(func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Sequence(func(b *der.Builder) {
					b.Sequence(func(b *der.Builder) { b.OctetString(hash) })
				})
			})
		}))
	}
	useRSA := func(c *crafted) { c.sigAlg = algorithm(oidRSA, []byte{5, 0}) }
	noAttrs := func(c *crafted) { c.attrs = nil }

	for _, c := range []struct {
		name   string
		key    crypto.Signer
		change func(*crafted)
		want   error
		rule   string
	}{
		{"good", ec, func(c *crafted) {}, nil, ""},
		{"good without attributes", ec, noAttrs, nil, ""},
		{"good RSA", rsaKey, useRSA, nil, ""},
		{"no content type attribute", ec, func(c *crafted) { c.attrs = c.attrs[1:] }, onecrypto.ErrFormat, "content-type"},
		{"no message digest", ec, func(c *crafted) { c.attrs = c.attrs[:1] }, onecrypto.ErrFormat, "message-digest"},
		{"two message digests", ec, func(c *crafted) { c.attrs = append(c.attrs, c.attrs[1]) }, onecrypto.ErrFormat, "attributes"},
		{"two digest values", ec, func(c *crafted) {
			c.attrs[1].Values = append(c.attrs[1].Values, octets([]byte{1}))
		}, onecrypto.ErrFormat, "message-digest"},
		{"wrong digest", ec, func(c *crafted) { c.content = []byte("other") }, onecrypto.ErrTampered, "message-digest"},
		{"wrong content type", ec, func(c *crafted) { c.contentType = cms.OIDTSTInfo }, onecrypto.ErrTampered, "content-type"},
		{"bare content of another type", ec, func(c *crafted) { c.attrs, c.contentType = nil, cms.OIDTSTInfo }, onecrypto.ErrFormat, "attributes"},
		{"empty attributes", ec, func(c *crafted) { c.attrs = []cms.Attribute{} }, onecrypto.ErrFormat, ""},
		{"attributes of indefinite length", ec, func(c *crafted) {
			c.wrap = func(content []byte) []byte { return append(append([]byte{0xa0, 0x80}, content...), 0, 0) }
		}, onecrypto.ErrFormat, ""},
		{"attributes with a long length", ec, func(c *crafted) {
			c.wrap = func(content []byte) []byte { return append([]byte{0xa0, 0x82, 0, byte(len(content))}, content...) }
		}, onecrypto.ErrFormat, ""},
		{"signing time twice", ec, func(c *crafted) {
			v := encode(func(b *der.Builder) { b.Time(time.Unix(0, 0)) })
			c.attrs = append(c.attrs, attribute(cms.OIDAttributeSigningTime, v, v))
		}, onecrypto.ErrFormat, "signing-time"},
		{"algorithm protection", ec, func(c *crafted) { c.attrs = append(c.attrs, protection(oidSHA256, oidECDSA)) }, nil, ""},
		{"algorithm protection, other digest", ec, func(c *crafted) {
			c.attrs = append(c.attrs, protection(oidSHA512, oidECDSA))
		}, onecrypto.ErrTampered, "algorithm-protection"},
		{"signing certificate", ec, func(c *crafted) {
			h := sha1.Sum(c.certificates[0])
			c.attrs = append(c.attrs, ess(h[:]))
		}, nil, ""},
		{"another signing certificate", ec, func(c *crafted) { c.attrs = append(c.attrs, ess(make([]byte, 20))) }, onecrypto.ErrTampered, "signing-certificate"},
		{"signed by another key", ec, func(c *crafted) { c.key = other }, onecrypto.ErrTampered, "signature"},
		{"algorithm of another key type", ec, useRSA, onecrypto.ErrWrongKey, "signature"},
		{"digest and signature disagree", ec, func(c *crafted) {
			c.digestAlg = oidSHA512
			sum := sha512.Sum512(c.content)
			c.attrs[1] = attribute(cms.OIDAttributeMessageDigest, octets(sum[:]))
		}, onecrypto.ErrFormat, "signature"},
		{"unknown signature algorithm", ec, func(c *crafted) { c.sigAlg = algorithm(data) }, onecrypto.ErrUnsupported, "signature"},
		{"unknown digest", ec, func(c *crafted) { c.digestAlg = data }, onecrypto.ErrUnsupported, "digest-algorithm"},
		{"unknown signer", ec, func(c *crafted) { c.serial = big.NewInt(8) }, onecrypto.ErrWrongKey, "signer-certificate"},
		{"PSS", rsaKey, func(c *crafted) { c.sigAlg, c.pssSalt = pss(oidSHA256, oidSHA256, 32), 32 }, nil, ""},
		{"PSS, other salt length", rsaKey, func(c *crafted) { c.sigAlg, c.pssSalt = pss(oidSHA256, oidSHA256, 20), 32 }, onecrypto.ErrTampered, "signature"},
		{"PSS, zero salt", rsaKey, func(c *crafted) { c.sigAlg, c.pssSalt = pss(oidSHA256, oidSHA256, 0), 32 }, onecrypto.ErrTampered, "signature"},
		{"PSS, mixed hashes", rsaKey, func(c *crafted) { c.sigAlg, c.pssSalt = pss(oidSHA256, oidSHA1, 32), 32 }, onecrypto.ErrTampered, "signature"},
		{"PSS, hash not the digest", rsaKey, func(c *crafted) { c.sigAlg, c.pssSalt = pss(oidSHA512, oidSHA512, 32), 32 }, onecrypto.ErrFormat, "signature"},
		{"PSS without parameters", rsaKey, func(c *crafted) { c.sigAlg = algorithm(oidPSS) }, onecrypto.ErrFormat, "signature"},
		{"Ed25519 without attributes", edKey, func(c *crafted) {
			c.attrs, c.digestAlg, c.sigAlg = nil, oidSHA512, algorithm(oidEd)
		}, nil, ""},
		{"Ed25519 with SHA-256", edKey, func(c *crafted) { c.sigAlg = algorithm(oidEd) }, onecrypto.ErrFormat, "signature"},
	} {
		m := newCrafted(t, c.key)
		c.change(m)
		msg := m.build(t)
		_, res, err := cms.VerifyBytes(msg, sigOnly)
		if c.want == nil {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
			continue
		}
		var se *cms.SignerError
		if c.rule != "" && (!errors.As(err, &se) || se.Rule != c.rule || res.Signers[0].SignatureValid) {
			t.Errorf("%s: rule %v", c.name, err)
		}
	}

	// A certificate that only shares the signer identifier does not displace
	// the signer's own.
	m, decoy := newCrafted(t, ec), newCrafted(t, other)
	m.certificates = [][]byte{decoy.certificates[0], m.certificates[0]}
	_, res, err := cms.VerifyBytes(m.build(t), sigOnly)
	if err != nil || !bytes.Equal(res.Signers[0].PKIXCertificate.Raw, m.certificates[1]) {
		t.Error("decoy certificate:", err)
	}
}
