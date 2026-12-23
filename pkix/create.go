package pkix

import (
	"crypto"
	"crypto/sha256"
	"io"
	"math/big"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/errs"
)

// timeZero is given to the policy for new data, which it judges without a time.
var timeZero time.Time

// CertificateTemplate is what goes into a new certificate.
type CertificateTemplate struct {
	// Subject may be the zero Name when the alternative names identify the
	// subject; make that extension critical.
	Subject   Name
	PublicKey PublicKeyInfo
	NotBefore time.Time
	NotAfter  time.Time
	// SerialNumber must be positive and at most 20 octets. Nil makes a random
	// one of 159 bits.
	SerialNumber *big.Int
	// Extensions are written in order. A subject key identifier (RFC 7093
	// method 1) and an authority key identifier are added unless present.
	Extensions Extensions
}

// NewSerialNumber returns a random positive serial number whose encoding is
// exactly octets long, from 9 to 20, which leaves 8*octets-2 random bits
// (RFC 5280 4.1.2.2). random is nil except in tests.
func NewSerialNumber(random io.Reader, octets int) (*big.Int, error) {
	if octets < 9 || octets > 20 {
		return nil, errs.New(errs.ErrPolicy, "pkix: a serial number takes 9 to 20 octets")
	}
	if random == nil {
		random = (*SignatureOptions)(nil).random()
	}
	b := make([]byte, octets)
	if _, err := io.ReadFull(random, b); err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "pkix: no randomness", err)
	}
	// Positive, and of constant length.
	b[0] = b[0]&0x3f | 0x40
	return new(big.Int).SetBytes(b), nil
}

// keyID is the key identifier of RFC 7093 2, method 1.
func keyID(p PublicKeyInfo) []byte {
	h := sha256.Sum256(p.PublicKey)
	return h[:20]
}

// nameBytes is the encoding written into a new structure: the received one
// when it is DER, and otherwise a fresh one.
func nameBytes(n Name) ([]byte, error) {
	if n.Raw != nil {
		read, err := ParseName(n.Raw)
		if err != nil {
			return nil, err
		}
		if isDER(n.Raw) {
			return n.Raw, nil
		}
		n = read
	}
	n, err := NewName(n.RDNs...)
	return n.Raw, err
}

func prepareCertificate(t *CertificateTemplate, parent *Certificate, key PublicKeyInfo, opts *SignatureOptions) (*Prepared, error) {
	if t == nil {
		return nil, malformed("certificate template (nil)")
	}
	subject, err := nameBytes(t.Subject)
	if err != nil {
		return nil, err
	}
	issuer := subject
	var authority []byte
	if parent != nil {
		// The issuer field is the issuer's subject, octet for octet.
		issuer = parent.Subject.Raw
		if id, ok := parent.SubjectKeyID(); ok {
			authority = id
		} else {
			authority = keyID(parent.PublicKey)
		}
	} else {
		authority = keyID(t.PublicKey)
	}
	subjectKey, err := ParsePublicKeyInfo(t.PublicKey.Raw)
	if err != nil {
		return nil, err
	}
	if t.NotBefore.IsZero() || t.NotAfter.Before(t.NotBefore) {
		return nil, errs.New(errs.ErrPolicy, "pkix: the validity period is empty")
	}
	serial := t.SerialNumber
	if serial == nil {
		if serial, err = NewSerialNumber(opts.value().Rand, 20); err != nil {
			return nil, err
		}
	}
	// RFC 5280 4.1.2.2.
	if serial.Sign() <= 0 || serial.BitLen() > 159 {
		return nil, errs.New(errs.ErrPolicy, "pkix: the serial number must be positive and at most 20 octets")
	}
	extensions := slices.Clone(t.Extensions)
	if _, ok := extensions.Find(oidSubjectKeyID); !ok {
		x, err := SubjectKeyIDExtension(keyID(t.PublicKey))
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, x)
	}
	if _, ok := extensions.Find(oidAuthorityKeyID); !ok {
		x, err := AuthorityKeyID{KeyID: authority}.Extension()
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, x)
	}
	return newPrepared(preparedCertificate, key, opts, func(b *der.Builder, algorithm AlgorithmIdentifier) (err error) {
		b.Sequence(func(b *der.Builder) {
			b.Explicit(0, func(b *der.Builder) { b.Int64(2) })
			b.BigInt(serial)
			writeAlgorithm(b, algorithm)
			b.Raw(issuer)
			b.Sequence(func(b *der.Builder) {
				b.Time(t.NotBefore)
				b.Time(t.NotAfter)
			})
			b.Raw(subject)
			b.Raw(subjectKey.der())
			b.Explicit(3, func(b *der.Builder) { err = writeExtensions(b, extensions) })
		})
		return err
	})
}

// PrepareCertificate is the first half of [CreateCertificate]. issuerKey is the
// key that will sign: the parent's, or the template's own when parent is nil.
func PrepareCertificate(t *CertificateTemplate, parent *Certificate, issuerKey PublicKeyInfo, opts *SignatureOptions) (*Prepared, error) {
	want := PublicKeyInfo{}
	switch {
	case parent != nil:
		want = parent.PublicKey
	case t != nil:
		want = t.PublicKey
	}
	if issuerKey.PublicKey == nil || string(issuerKey.Raw) != string(want.Raw) {
		return nil, errs.New(errs.ErrWrongKey, "pkix: that is not the issuer's key")
	}
	return prepareCertificate(t, parent, issuerKey, opts)
}

// CompleteCertificate adds the signature to a prepared certificate, after
// checking it.
func (p *Prepared) CompleteCertificate(signature []byte) (*Certificate, error) {
	raw, err := p.complete(preparedCertificate, signature)
	if err != nil {
		return nil, err
	}
	return ParseCertificate(raw, nil)
}

// CreateCertificate makes a certificate of the template, issued by parent and
// signed by signer, which must hold parent's key. A nil parent makes a
// self-signed certificate, and signer must then hold the template's key.
//
// It writes what it is told: whether the parent may issue, what the subject may
// be called and for how long are the business of [Authority].
func CreateCertificate(t *CertificateTemplate, parent *Certificate, signer crypto.Signer, opts *SignatureOptions) (*Certificate, error) {
	var key PublicKeyInfo
	var err error
	switch {
	case t == nil:
		return nil, malformed("certificate template (nil)")
	case parent != nil:
		key, err = issuerKey(parent, signer)
	case signer == nil || !t.PublicKey.holds(signer.Public()):
		err = errs.New(errs.ErrWrongKey, "pkix: a self-signed certificate is signed with its own key")
	default:
		key = t.PublicKey
	}
	if err != nil {
		return nil, err
	}
	p, err := prepareCertificate(t, parent, key, opts)
	if err != nil {
		return nil, err
	}
	signature, err := p.sign(signer, opts)
	if err != nil {
		return nil, err
	}
	return p.CompleteCertificate(signature)
}

// RevocationEntry is one certificate to list as revoked.
type RevocationEntry struct {
	SerialNumber   *big.Int
	RevocationDate time.Time
	// Reason is written when HasReason.
	Reason    RevocationReason
	HasReason bool
	// InvalidityDate is written unless zero.
	InvalidityDate time.Time
	// Extensions are added to the entry, such as the certificate issuer of an
	// indirect list.
	Extensions Extensions
}

// CRLTemplate is what goes into a new revocation list.
type CRLTemplate struct {
	ThisUpdate time.Time
	// NextUpdate is required: a list without one can never be known to be
	// current.
	NextUpdate time.Time
	// Number is the CRL number, required.
	Number *big.Int
	// BaseNumber, when set, makes a delta list against the complete list of
	// that number.
	BaseNumber *big.Int
	Entries    []RevocationEntry
	// Scope, when set, is written as the issuing distribution point.
	Scope *IssuingDistributionPoint
	// DeltaPoints, on a complete list, says where delta lists are.
	DeltaPoints []DistributionPoint
	// Extensions are added after those above and the authority key identifier.
	Extensions Extensions
}

func refused(msg string) error { return errs.New(errs.ErrPolicy, "pkix: "+msg) }

func prepareCRL(t *CRLTemplate, issuer *Certificate, key PublicKeyInfo, opts *SignatureOptions) (*Prepared, error) {
	if t == nil || issuer == nil {
		return nil, malformed("CRL template or issuer (nil)")
	}
	switch {
	case t.ThisUpdate.IsZero() || t.NextUpdate.Before(t.ThisUpdate):
		return nil, refused("nextUpdate is required and not before thisUpdate (RFC 5280 5.1.2.5)")
	case t.Number == nil:
		return nil, refused("a CRL number is required (RFC 5280 5.2.3)")
	case t.BaseNumber != nil && t.Number.Cmp(t.BaseNumber) <= 0:
		return nil, refused("a delta list is numbered above its base (RFC 5280 5.2.4)")
	case t.BaseNumber != nil && t.DeltaPoints != nil:
		return nil, refused("a delta list does not point to delta lists (RFC 5280 5.2.6)")
	}
	var extensions Extensions
	add := func(x Extension, err error) error {
		extensions = append(extensions, x)
		return err
	}
	authority, ok := issuer.SubjectKeyID()
	if !ok {
		authority = keyID(issuer.PublicKey)
	}
	if err := add(AuthorityKeyID{KeyID: authority}.Extension()); err != nil {
		return nil, err
	}
	if err := add(CRLNumberExtension(t.Number)); err != nil {
		return nil, err
	}
	if t.BaseNumber != nil {
		if err := add(DeltaCRLIndicatorExtension(t.BaseNumber)); err != nil {
			return nil, err
		}
	}
	if t.Scope != nil {
		if err := add(t.Scope.Extension()); err != nil {
			return nil, err
		}
	}
	if t.DeltaPoints != nil {
		if err := add(FreshestCRLExtension(t.DeltaPoints)); err != nil {
			return nil, err
		}
	}
	extensions = append(extensions, t.Extensions...)

	entries := make([]Extensions, len(t.Entries))
	for i, e := range t.Entries {
		if e.SerialNumber == nil || e.SerialNumber.BitLen() > 512 || e.RevocationDate.IsZero() {
			return nil, malformed("CRL entry: serial number and date are required")
		}
		if e.HasReason && e.Reason == ReasonRemoveFromCRL && t.BaseNumber == nil {
			return nil, refused("removeFromCRL belongs to delta lists only (RFC 5280 5.3.1)")
		}
		var list Extensions
		if e.HasReason {
			x, err := ReasonCodeExtension(e.Reason)
			if err != nil {
				return nil, err
			}
			list = append(list, x)
		}
		if !e.InvalidityDate.IsZero() {
			x, err := InvalidityDateExtension(e.InvalidityDate)
			if err != nil {
				return nil, err
			}
			list = append(list, x)
		}
		entries[i] = append(list, e.Extensions...)
	}

	return newPrepared(preparedCRL, key, opts, func(b *der.Builder, algorithm AlgorithmIdentifier) (err error) {
		b.Sequence(func(b *der.Builder) {
			b.Int64(1)
			writeAlgorithm(b, algorithm)
			b.Raw(issuer.Subject.Raw)
			b.Time(t.ThisUpdate)
			b.Time(t.NextUpdate)
			// RFC 5280 5.1.2.6: no empty list.
			if len(t.Entries) > 0 {
				b.Sequence(func(b *der.Builder) {
					for i, e := range t.Entries {
						b.Sequence(func(b *der.Builder) {
							b.BigInt(e.SerialNumber)
							b.Time(e.RevocationDate)
							if len(entries[i]) > 0 {
								if e := writeExtensions(b, entries[i]); e != nil {
									err = e
								}
							}
						})
					}
				})
			}
			b.Explicit(0, func(b *der.Builder) {
				if e := writeExtensions(b, extensions); e != nil {
					err = e
				}
			})
		})
		return err
	})
}

// PrepareCRL is the first half of [CreateCRL].
func PrepareCRL(t *CRLTemplate, issuer *Certificate, opts *SignatureOptions) (*Prepared, error) {
	if issuer == nil {
		return nil, malformed("issuer (nil)")
	}
	return prepareCRL(t, issuer, issuer.PublicKey, opts)
}

// CompleteCRL adds the signature to a prepared revocation list, after checking
// it.
func (p *Prepared) CompleteCRL(signature []byte) (*CRL, error) {
	raw, err := p.complete(preparedCRL, signature)
	if err != nil {
		return nil, err
	}
	return ParseCRL(raw, nil)
}

// CreateCRL makes a revocation list of issuer, signed by signer, which must
// hold issuer's key. It does not check that issuer may sign revocation lists;
// [Authority.CreateCRL] does.
func CreateCRL(t *CRLTemplate, issuer *Certificate, signer crypto.Signer, opts *SignatureOptions) (*CRL, error) {
	if issuer == nil {
		return nil, malformed("issuer (nil)")
	}
	key, err := issuerKey(issuer, signer)
	if err != nil {
		return nil, err
	}
	p, err := prepareCRL(t, issuer, key, opts)
	if err != nil {
		return nil, err
	}
	signature, err := p.sign(signer, opts)
	if err != nil {
		return nil, err
	}
	return p.CompleteCRL(signature)
}
