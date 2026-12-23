package scep

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/online/internal/enroll"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

const (
	digitalSignature = x509.KeyUsageDigitalSignature
	keyEncipherment  = x509.KeyUsageKeyEncipherment
)

func limits() policy.Limits { return policy.Limits{} }

// envelope is EnvelopedData with AES-128-CBC content and RSA PKCS #1 v1.5 key
// transport (RFC 8894 3.2.2), for requests Client.keyTransport has let
// through. It is built here because the v1.5 transport is SCEP's and nothing
// else should write it by default.
func envelope(data []byte, to *pkix.Certificate, toKey *rsa.PublicKey) ([]byte, error) {
	secret := make([]byte, 32)
	rand.Read(secret)
	key, iv := secret[:16], secret[16:]
	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, toKey, key)
	if err != nil {
		return nil, enroll.Unsupported("scep: the authority's key cannot take the content key")
	}
	pad := aes.BlockSize - len(data)%aes.BlockSize
	padded := append(bytes.Clone(data), bytes.Repeat([]byte{byte(pad)}, pad)...)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(padded, padded)
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.OID(cms.OIDEnvelopedData)
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Int64(0)
				b.Set(func(b *der.Builder) {
					b.Sequence(func(b *der.Builder) {
						b.Int64(0)
						b.Sequence(func(b *der.Builder) {
							b.Raw(to.Issuer.Raw)
							b.BigInt(to.SerialNumber)
						})
						b.Sequence(func(b *der.Builder) {
							b.OID(oidRSA)
							b.Null()
						})
						b.OctetString(encrypted)
					})
				})
				b.Sequence(func(b *der.Builder) {
					b.OID(cms.OIDData)
					b.Sequence(func(b *der.Builder) {
						b.OID(oidAES128CBC)
						b.OctetString(iv)
					})
					b.Primitive(der.ClassContext, 0, padded)
				})
			})
		})
	})
	return b.Bytes()
}

func attribute(id asn1.ObjectIdentifier, value func(*der.Builder)) (cms.Attribute, error) {
	var b der.Builder
	value(&b)
	v, err := b.Bytes()
	return cms.Attribute{Type: id, Values: [][]byte{v}}, err
}

// build makes the pkiMessage: the data enveloped for the authority, then
// signed with the transaction's certificate.
func build(messageType string, data []byte, t *Transaction, nonce []byte, to *pkix.Certificate, toKey *rsa.PublicKey) ([]byte, error) {
	content, err := envelope(data, to, toKey)
	if err != nil {
		return nil, err
	}
	var attributes []cms.Attribute
	for _, a := range []struct {
		id    asn1.ObjectIdentifier
		value func(*der.Builder)
	}{
		{oidMessageType, func(b *der.Builder) { b.PrintableString(messageType) }},
		{oidTransactionID, func(b *der.Builder) { b.PrintableString(t.id) }},
		{oidSenderNonce, func(b *der.Builder) { b.OctetString(nonce) }},
	} {
		x, err := attribute(a.id, a.value)
		if err != nil {
			return nil, err
		}
		attributes = append(attributes, x)
	}
	return cms.SignBytes(content, []cms.Signer{{PKIXCertificate: t.signer, Key: t.key, Digest: crypto.SHA256,
		SignedAttributes: attributes}}, nil)
}

// single returns the one value of a signed attribute.
func single(s *cms.SignerInfo, id asn1.ObjectIdentifier, tag uint32) (string, bool) {
	values, ok := s.SignedAttribute(id)
	if !ok || len(values) != 1 {
		return "", false
	}
	e, err := der.Options{}.Decode(values[0])
	if err != nil || !e.IsUniversal(tag) || e.Constructed {
		return "", false
	}
	return string(e.Content), true
}

// parsed is a reply whose structure has been read and nothing else.
type parsed struct {
	sd *cms.SignedData
	// The signed attributes.
	messageType, status, failInfo, transaction, recipientNonce string
}

func parseReply(data []byte) (*parsed, error) {
	sd, err := cms.ParseSignedData(data, limits())
	if err != nil {
		return nil, err
	}
	if len(sd.Signers) != 1 || !sd.ContentType.Equal(cms.OIDData) {
		return nil, enroll.Malformed("scep: the reply is not a signed pkiMessage")
	}
	s := sd.Signers[0]
	p := &parsed{sd: sd}
	var a, b, c, d bool
	p.messageType, a = single(s, oidMessageType, der.TagPrintableString)
	p.status, b = single(s, oidPKIStatus, der.TagPrintableString)
	p.transaction, c = single(s, oidTransactionID, der.TagPrintableString)
	p.recipientNonce, d = single(s, oidRecipientNonce, der.TagOctetString)
	if !a || !b || !c || !d {
		return nil, enroll.Malformed("scep: the reply lacks an attribute, or holds one twice")
	}
	p.failInfo, _ = single(s, oidFailInfo, der.TagPrintableString)
	return p, nil
}

// reply checks who signed, that it answers this request, and then reads it.
func (c *Client) reply(data []byte, ca *trustSet, t *Transaction, nonce []byte) (*Response, error) {
	p, err := parseReply(data)
	if err != nil {
		return nil, err
	}
	s := p.sd.Signers[0]
	if err := enroll.CheckAlgorithm(s.DigestAlgorithm, c.AllowSHA1); err != nil {
		return nil, err
	}
	if err := enroll.CheckAlgorithm(s.SignatureAlgorithm, c.AllowSHA1); err != nil {
		return nil, err
	}
	// The signer must be one of the accepted certificates: what the reply
	// carries is not believed. Those turned down are offered too, so that the
	// error can name the signer.
	candidates := slices.Clone(ca.use)
	for _, r := range ca.refused {
		candidates = append(candidates, r.cert)
	}
	opts := &cms.VerifyOptions{SignatureOnly: true, PKIXCertificates: candidates}
	var result *cms.Result
	if p.sd.Detached {
		// Failure and pending replies have no content (RFC 8894 3.2.2).
		result, err = p.sd.VerifyDetached(bytes.NewReader(nil), opts)
	} else {
		result, err = p.sd.Verify(opts)
	}
	if err != nil {
		return nil, err
	}
	signer := result.Signers[0].PKIXCertificate
	known := false
	for _, x := range ca.use {
		known = known || signer != nil && bytes.Equal(x.Raw, signer.Raw)
	}
	if !known && signer != nil {
		return nil, enroll.Unverified("scep: the reply is signed by " + describe(signer) +
			", which is not an accepted certificate of the authority" + ca.turnedDown())
	}
	if !known || !result.Signers[0].SignatureValid {
		return nil, enroll.Unverified("scep: the reply is not signed by the authority")
	}
	if p.transaction != t.id {
		return nil, enroll.Unverified("scep: the reply belongs to another transaction")
	}
	if p.recipientNonce != string(nonce) {
		return nil, enroll.Unverified("scep: the reply does not answer this request")
	}
	if p.messageType != certRep {
		return nil, enroll.Malformed("scep: the reply is not a CertRep")
	}
	switch p.status {
	case "2":
		name, ok := failNames[p.failInfo]
		if !ok {
			return nil, enroll.Malformed("scep: a failure without a known reason")
		}
		return &Response{Status: Failure, FailInfo: name}, nil
	case "3":
		return &Response{Status: Pending, Transaction: t}, nil
	case "0":
	default:
		return nil, enroll.Malformed("scep: unknown status")
	}
	if len(p.sd.Content) == 0 {
		return nil, enroll.Malformed("scep: success without content")
	}
	plain, opened, err := cms.DecryptBytes(p.sd.Content, []cms.RecipientKey{{PKIXCertificate: t.signer, Key: t.key}},
		&cms.DecryptOptions{AllowLegacyCiphers: c.AllowTripleDES, AllowUnauthenticated: true})
	if err != nil {
		return nil, err
	}
	// DecryptOptions.AllowLegacyCiphers reads RC2 as well, which was not asked for.
	if opened.Cipher == policy.RC2CBC {
		return nil, enroll.Refused("scep: the reply is encrypted with RC2")
	}
	list, err := degenerate(plain)
	if err != nil {
		return nil, err
	}
	out := &Response{Status: Success, Certificates: list.Certificates}
	if len(list.CRLs) > 0 {
		out.CRL = list.CRLs[0]
	}
	if t.want.PublicKey == nil {
		return out, nil
	}
	var refused error = enroll.Malformed("scep: success without a certificate")
	for _, x := range list.Certificates {
		if refused = t.want.Check(x); refused == nil {
			if err := enroll.CheckAlgorithm(x.SignatureAlgorithm, c.AllowSHA1); err != nil {
				return nil, err
			}
			if c.Fingerprint != nil && !ca.issued(x, list.Certificates, time.Now()) {
				return nil, enroll.Unverified("scep: the certificate was not issued under the pinned CA")
			}
			out.Certificate = x
			return out, nil
		}
	}
	return nil, refused
}
