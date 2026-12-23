package cmp

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"hash"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/msgsign"
	"recursiveai.org/go/onecrypto/online/internal/enroll"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

var (
	oidPBM    = asn1.ObjectIdentifier{1, 2, 840, 113533, 7, 66, 13}
	oidPBMAC1 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 14}
	oidPBKDF2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}

	oidSHA1       = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidHMACSHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACSHA1b  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 8, 1, 2} // the form of RFC 4210
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACSHA384 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACSHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
)

const (
	defaultIterations = 10_000
	maxIterations     = 1_000_000
)

// hashOf names a hash by its own identifier, hmacOf by that of HMAC over it.
func hashOf(id asn1.ObjectIdentifier) (func() hash.Hash, bool) {
	switch {
	case id.Equal(oidSHA1):
		return sha1.New, true
	case id.Equal(oidSHA256):
		return sha256.New, true
	case id.Equal(oidSHA384):
		return sha512.New384, true
	case id.Equal(oidSHA512):
		return sha512.New, true
	}
	return nil, false
}

func hmacOf(id asn1.ObjectIdentifier) (func() hash.Hash, bool) {
	switch {
	case id.Equal(oidHMACSHA1), id.Equal(oidHMACSHA1b):
		return sha1.New, true
	case id.Equal(oidHMACSHA256):
		return sha256.New, true
	case id.Equal(oidHMACSHA384):
		return sha512.New384, true
	case id.Equal(oidHMACSHA512):
		return sha512.New, true
	}
	return nil, false
}

// macParameters makes the protection algorithm of a new message.
func macParameters(p *Protection) (pkix.AlgorithmIdentifier, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	count := p.Iterations
	if count == 0 {
		count = defaultIterations
	}
	if count < 100 || count > maxIterations {
		return pkix.AlgorithmIdentifier{}, enroll.Unsupported("cmp: the iteration count is out of range")
	}
	algorithm := func(b *der.Builder, id asn1.ObjectIdentifier, null bool) {
		b.Sequence(func(b *der.Builder) {
			b.OID(id)
			if null {
				b.Null()
			}
		})
	}
	var b der.Builder
	id := oidPBM
	b.Sequence(func(b *der.Builder) {
		if !p.PBMAC1 {
			b.OctetString(salt)
			algorithm(b, oidSHA256, false)
			b.Int64(int64(count))
			algorithm(b, oidHMACSHA256, true)
			return
		}
		id = oidPBMAC1
		b.Sequence(func(b *der.Builder) {
			b.OID(oidPBKDF2)
			b.Sequence(func(b *der.Builder) {
				b.OctetString(salt)
				b.Int64(int64(count))
				b.Int64(32)
				algorithm(b, oidHMACSHA256, true)
			})
		})
		algorithm(b, oidHMACSHA256, true)
	})
	params, err := b.Bytes()
	return pkix.AlgorithmIdentifier{Algorithm: id, Parameters: params}, err
}

// mac computes the password-based protection of data under alg (RFC 9481
// 6.1). The iteration count and lengths come from the sender of the message
// and are bounded before any work.
func mac(alg pkix.AlgorithmIdentifier, secret, data []byte, allowSHA1 bool) ([]byte, error) {
	bad := malformed("password-based protection parameters")
	e, err := derOptions.Decode(alg.Parameters)
	if err != nil {
		return nil, bad
	}
	f, err := sequence(e, 4, "protection parameters")
	if err != nil {
		return nil, bad
	}
	weak := enroll.Unsupported("cmp: the protection uses SHA-1 to derive the key, which was not allowed")
	algorithmOID := func(e der.Element) (asn1.ObjectIdentifier, error) {
		a, err := pkix.ParseAlgorithmIdentifier(e)
		return a.Algorithm, err
	}
	count := func(e der.Element) (int, error) {
		n, err := e.Int64()
		if err != nil || n < 1 {
			return 0, bad
		}
		if n > maxIterations {
			return 0, enroll.Limit("cmp: the server asks for too many iterations")
		}
		return int(n), nil
	}
	salt := func(e der.Element) ([]byte, error) {
		s, err := e.OctetString()
		if err != nil || !e.IsUniversal(der.TagOctetString) || len(s) > 1024 {
			return nil, bad
		}
		return s, nil
	}
	var key []byte
	var macHash func() hash.Hash
	switch {
	case alg.Algorithm.Equal(oidPBM):
		if len(f) != 4 {
			return nil, bad
		}
		s, err := salt(f[0])
		if err != nil {
			return nil, err
		}
		owf, err := algorithmOID(f[1])
		if err != nil {
			return nil, bad
		}
		n, err := count(f[2])
		if err != nil {
			return nil, err
		}
		id, err := algorithmOID(f[3])
		if err != nil {
			return nil, bad
		}
		newHash, ok := hashOf(owf)
		if macHash, ok = hmacOfIf(id, ok); !ok {
			return nil, enroll.Unsupported("cmp: unknown password-based MAC algorithms")
		}
		if owf.Equal(oidSHA1) && !allowSHA1 {
			return nil, weak
		}
		h := newHash()
		h.Write(secret)
		h.Write(s)
		key = h.Sum(nil)
		// RFC 9810 5.1.3.1: the count includes the first hash.
		for range n - 1 {
			h.Reset()
			h.Write(key)
			key = h.Sum(key[:0])
		}
	case alg.Algorithm.Equal(oidPBMAC1):
		if len(f) != 2 {
			return nil, bad
		}
		kdf, err := sequence(f[0], 2, "key derivation")
		if err != nil || len(kdf) != 2 {
			return nil, bad
		}
		if id, err := kdf[0].OID(); err != nil || !id.Equal(oidPBKDF2) {
			return nil, enroll.Unsupported("cmp: PBMAC1 with a derivation other than PBKDF2")
		}
		p, err := sequence(kdf[1], 4, "PBKDF2 parameters")
		if err != nil || len(p) < 3 {
			return nil, bad
		}
		s, err := salt(p[0])
		if err != nil {
			return nil, err
		}
		n, err := count(p[1])
		if err != nil {
			return nil, err
		}
		// RFC 9579 5: the key length is given.
		length, err := p[2].Int64()
		if err != nil || !p[2].IsUniversal(der.TagInteger) || length < 20 || length > 128 {
			return nil, bad
		}
		prf := oidHMACSHA1
		if len(p) == 4 {
			if prf, err = algorithmOID(p[3]); err != nil {
				return nil, bad
			}
		}
		id, err := algorithmOID(f[1])
		if err != nil {
			return nil, bad
		}
		newHash, ok := hmacOf(prf)
		if macHash, ok = hmacOfIf(id, ok); !ok {
			return nil, enroll.Unsupported("cmp: unknown PBMAC1 algorithms")
		}
		if (prf.Equal(oidHMACSHA1) || prf.Equal(oidHMACSHA1b)) && !allowSHA1 {
			return nil, weak
		}
		if key, err = pbkdf2.Key(newHash, string(secret), s, n, int(length)); err != nil {
			return nil, enroll.Unsupported("cmp: the key cannot be derived")
		}
	default:
		return nil, enroll.Unsupported("cmp: unknown password-based protection")
	}
	m := hmac.New(macHash, key)
	m.Write(data)
	return m.Sum(nil), nil
}

func hmacOfIf(id asn1.ObjectIdentifier, also bool) (func() hash.Hash, bool) {
	h, ok := hmacOf(id)
	return h, ok && also
}

// signerHolds reports whether signer holds the key of c.
func signerHolds(signer crypto.Signer, c *pkix.Certificate) error {
	info, err := pkix.NewPublicKeyInfo(signer.Public())
	if err != nil {
		return err
	}
	if !bytes.Equal(info.PublicKey, c.PublicKey.PublicKey) {
		return enroll.Unsupported("cmp: the signing key does not belong to the certificate")
	}
	return nil
}

// prepare sets up a signature over data by any key the module can sign with.
func prepare(signer crypto.Signer, data []byte) (*pkix.Prepared, error) {
	info, err := pkix.NewPublicKeyInfo(signer.Public())
	if err != nil {
		return nil, err
	}
	return pkix.PrepareMessage(data, info, nil)
}

// sign signs data.
func sign(signer crypto.Signer, data []byte) (pkix.AlgorithmIdentifier, []byte, error) {
	var none pkix.AlgorithmIdentifier
	p, err := prepare(signer, data)
	if err != nil {
		return none, nil, err
	}
	sig, err := msgsign.Sign(signer, rand.Reader, data, p.ToSign(), p.SignerOpts())
	if err != nil {
		return none, nil, err
	}
	alg, err := p.CompleteMessage(sig)
	return alg, sig, err
}

// verify checks the protection of a reply.
func (c *Client) verify(m *Message) error {
	if m.ProtectionAlgorithm == nil || m.Protection == nil {
		return enroll.Unverified("cmp: the reply is not protected")
	}
	data, err := protected(m.header, m.body)
	if err != nil {
		return err
	}
	alg := *m.ProtectionAlgorithm
	if alg.Algorithm.Equal(oidPBM) || alg.Algorithm.Equal(oidPBMAC1) {
		if len(c.Protection.Secret) == 0 {
			return enroll.Unverified("cmp: the reply is protected with a secret and there is none")
		}
		want, err := mac(alg, c.Protection.Secret, data, c.AllowSHA1)
		if err != nil {
			return err
		}
		if !hmac.Equal(want, m.Protection) {
			return enroll.Unverified("cmp: the protection of the reply does not verify")
		}
		return nil
	}
	// RFC 9483 3.2: one kind of protection for all messages of an operation.
	if len(c.Protection.Secret) > 0 && !c.AllowSignedReplies {
		return enroll.Unverified("cmp: the reply is signed although the request was protected with a shared secret " +
			"(see Client.AllowSignedReplies)")
	}
	if len(c.Trusted) == 0 {
		return enroll.Unverified("cmp: the reply is signed and no certificate is trusted")
	}
	if err := enroll.CheckAlgorithm(alg, c.AllowSHA1); err != nil {
		return err
	}
	tried := 0
	for _, list := range [][]*pkix.Certificate{m.ExtraCertificates, c.Trusted} {
		for _, cert := range list {
			if !namesSender(m, cert) {
				continue
			}
			if tried++; tried > 8 {
				break
			}
			if _, err := cert.PublicKey.Verify(alg, data, m.Protection, nil); err != nil {
				continue
			}
			if c.trusts(cert, m.ExtraCertificates) {
				return c.fromRecipient(m)
			}
		}
	}
	return enroll.Unverified("cmp: the reply is not signed by a trusted server certificate; one that is not itself " +
		"in Client.Trusted needs the extended key usage id-kp-cmcCA or id-kp-cmcRA")
}

// fromRecipient checks that a signed reply names the server the client wrote
// to. A reply protected with the secret is identified by the secret, and
// servers commonly leave its sender empty.
func (c *Client) fromRecipient(m *Message) error {
	if c.AllowOtherSender || len(c.Recipient.RDNs) == 0 {
		return nil
	}
	if m.Sender.Kind != pkix.DirectoryName || !m.Sender.Directory.Match(c.Recipient) {
		return enroll.Unverified("cmp: the sender of the reply is not Client.Recipient (see Client.AllowOtherSender)")
	}
	return nil
}

// mayProtect reports whether a certificate that is not itself trusted may
// sign replies: it names a certificate management role (RFC 6402 2.10, RFC
// 9483 3.4), or withoutRole is set and its extended key usage does not exclude
// that.
func mayProtect(cert *pkix.Certificate, withoutRole bool) bool {
	usages, err := cert.Extensions.ExtendedKeyUsage()
	if err != nil {
		return false
	}
	for _, u := range usages {
		if u.Equal(oidCMCCA) || u.Equal(oidCMCRA) || withoutRole && u.Equal(oidAnyUsage) {
			return true
		}
	}
	_, present := cert.Extensions.Find(oidExtKeyUsage)
	return withoutRole && !present
}

var (
	oidCMCCA       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 27}
	oidCMCRA       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 28}
	oidAnyUsage    = asn1.ObjectIdentifier{2, 5, 29, 37, 0}
	oidExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
)

// namesSender reports whether the header allows cert to be the signer: the
// sender, when it is a name, is its subject, and the key identifier, when
// both have one, is its own.
func namesSender(m *Message, cert *pkix.Certificate) bool {
	if m.Sender.Kind == pkix.DirectoryName && len(m.Sender.Directory.RDNs) > 0 && !m.Sender.Directory.Match(cert.Subject) {
		return false
	}
	if ski, ok := cert.SubjectKeyID(); ok && len(m.SenderKID) > 0 && !bytes.Equal(ski, m.SenderKID) {
		return false
	}
	return true
}

func (c *Client) trusts(cert *pkix.Certificate, extra []*pkix.Certificate) bool {
	if usage, present, err := cert.KeyUsage(); err != nil || present && usage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}
	for _, t := range c.Trusted {
		if bytes.Equal(t.Raw, cert.Raw) {
			return true
		}
	}
	// An authority also certifies devices and TLS servers, which do not speak
	// for the management server.
	if !mayProtect(cert, c.AllowSignerWithoutRole) {
		return false
	}
	_, err := validate.Validate(cert, &validate.Options{Anchors: validate.Anchors(c.Trusted...), Intermediates: extra, Revocation: validate.RequireNone})
	return err == nil
}
