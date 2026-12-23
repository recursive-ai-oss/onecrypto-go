package cms

import (
	"crypto/x509"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
)

// CertificatesOnly returns a DER SignedData without content or signers that
// carries certificates and revocation lists, the S/MIME "certs-only" message
// (RFC 8551 3.8). crls are encoded CertificateLists. Read it with
// [ParseSignedData]; verifying it returns [ErrNoSigners].
func CertificatesOnly(certs []*x509.Certificate, crls [][]byte) ([]byte, error) {
	raw := make([][]byte, len(certs))
	for i, c := range certs {
		if c != nil {
			raw[i] = c.Raw
		}
	}
	return certificatesOnly(raw, crls)
}

// PKIXCertificatesOnly is CertificatesOnly for certificates with keys
// crypto/x509 cannot hold.
func PKIXCertificatesOnly(certs []*pkix.Certificate, crls [][]byte) ([]byte, error) {
	raw := make([][]byte, len(certs))
	for i, c := range certs {
		if c != nil {
			raw[i] = c.Raw
		}
	}
	return certificatesOnly(raw, crls)
}

func certificatesOnly(certs, crls [][]byte) ([]byte, error) {
	for _, c := range certs {
		if len(c) == 0 {
			return nil, malformed("certificate")
		}
	}
	for _, crl := range crls {
		e, err := der.Options{DER: true}.Decode(crl)
		if err != nil || !e.IsUniversal(der.TagSequence) {
			return nil, malformed("revocation list")
		}
	}
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.OID(OIDSignedData)
		b.Explicit(0, func(b *der.Builder) {
			b.Sequence(func(b *der.Builder) {
				b.Int64(1)
				b.Set(func(*der.Builder) {})
				b.Sequence(func(b *der.Builder) { b.OID(OIDData) })
				if len(certs) > 0 {
					b.SetOf(der.ClassContext, 0, func(b *der.Builder) {
						for _, c := range certs {
							b.Raw(c)
						}
					})
				}
				if len(crls) > 0 {
					b.SetOf(der.ClassContext, 1, func(b *der.Builder) {
						for _, c := range crls {
							b.Raw(c)
						}
					})
				}
				b.Set(func(*der.Builder) {})
			})
		})
	})
	return b.Bytes()
}
