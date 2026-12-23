package pkix

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"net/netip"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// The calls in this file make a small development or private CA with one line
// each. Unlike the rest of the package they read the clock and choose the keys:
// ECDSA P-256 for signing and RSA of 3072 bits for encryption. Anything else is
// the business of [Authority].

// Identity is a certificate with its private key. They feed the signers of
// packages cms and xmldsig as they are, as PKIXCertificate and Key.
type Identity struct {
	Certificate *Certificate
	PrivateKey  crypto.Signer
}

// String does not show the key, so that printing or logging does not leak it.
func (Identity) String() string { return "pkix.Identity" }

// GoString does the same for %#v.
func (v Identity) GoString() string { return v.String() }

const rootDays = 3650

func newKey() (crypto.Signer, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "pkix: key generation", err)
	}
	return k, nil
}

func commonName(s string) (Name, error) {
	a, err := NewAttribute(OIDCommonName, s)
	if err != nil {
		return Name{}, err
	}
	return NewName(RDN{a})
}

// NamesOf reads each text as an IP address, an e-mail address (it holds an
// "@") or else a DNS name.
func NamesOf(texts ...string) []GeneralName {
	out := make([]GeneralName, len(texts))
	for i, s := range texts {
		if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
			out[i] = GeneralName{Kind: IPAddress, IP: ip.AsSlice()}
		} else if strings.Contains(s, "@") {
			out[i] = GeneralName{Kind: RFC822Name, Text: s}
		} else {
			out[i] = GeneralName{Kind: DNSName, Text: s}
		}
	}
	return out
}

// CreateCA makes a new root with the common name, valid for ten years from now.
func CreateCA(name string) (*Identity, error) {
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	subject, err := commonName(name)
	if err != nil {
		return nil, err
	}
	c, err := CreateRoot(subject, key, time.Now(), rootDays, nil)
	if err != nil {
		return nil, err
	}
	return &Identity{Certificate: c, PrivateKey: key}, nil
}

// Issue certifies the request under the profile, from now, for as long as the
// profile and the CA allow. The names in the request are the requester's claim.
func (ca *Identity) Issue(request *CertificateRequest, profile Profile) (*Certificate, error) {
	a, err := NewAuthority(ca.Certificate, ca.PrivateKey, nil)
	if err != nil {
		return nil, err
	}
	return a.Issue(&IssueRequest{Request: request, Profile: profile, NotBefore: time.Now()})
}

func (ca *Identity) issueNew(profile Profile, key crypto.Signer, subject string, names []GeneralName) (*Identity, error) {
	a, err := NewAuthority(ca.Certificate, ca.PrivateKey, nil)
	if err != nil {
		return nil, err
	}
	name, err := commonName(subject)
	if err != nil {
		return nil, err
	}
	public, err := signerKeyInfo(key)
	if err != nil {
		return nil, err
	}
	c, err := a.Issue(&IssueRequest{Subject: name, PublicKey: public, Profile: profile, NotBefore: time.Now(), Names: names})
	if err != nil {
		return nil, err
	}
	return &Identity{Certificate: c, PrivateKey: key}, nil
}

func (ca *Identity) issueKind(profile Profile, subject string, names []GeneralName) (*Identity, error) {
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	return ca.issueNew(profile, key, subject, names)
}

// IssueTLSServer makes a key and a server certificate for the host names and IP
// addresses. The first is also the common name.
func (ca *Identity) IssueTLSServer(names ...string) (*Identity, error) {
	if len(names) == 0 {
		return nil, refuse("names", "a server needs a name")
	}
	return ca.issueKind(TLSServerProfile(), names[0], NamesOf(names...))
}

// IssueTLSClient makes a key and a client certificate. The name is the common
// name, and also an alternative name when it can be one: an address, an e-mail
// address or a host name without spaces.
func (ca *Identity) IssueTLSClient(name string) (*Identity, error) {
	names := NamesOf(name)
	if !plainName(names[0]) {
		names = nil
	}
	return ca.issueKind(TLSClientProfile(), name, names)
}

// IssueSigner makes a key and an S/MIME signing certificate for the address.
func (ca *Identity) IssueSigner(email string) (*Identity, error) {
	return ca.issueKind(SMIMEProfile(), email, []GeneralName{{Kind: RFC822Name, Text: email}})
}

// IssueEncryption makes an RSA key and an S/MIME encryption certificate for the
// address. The PrivateKey of the result is an *rsa.PrivateKey.
func (ca *Identity) IssueEncryption(email string) (*Identity, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, errs.Wrap(errs.ErrUnsupported, "pkix: key generation", err)
	}
	p := SMIMEProfile()
	p.KeyUsage = 0
	return ca.issueNew(p, key, email, []GeneralName{{Kind: RFC822Name, Text: email}})
}

// IssueTimeStamping makes a key and a time-stamping certificate.
func (ca *Identity) IssueTimeStamping(name string) (*Identity, error) {
	return ca.issueKind(TimeStampingProfile(), name, nil)
}

// Revoke returns a revocation list naming the certificates, which this CA must
// have issued, valid for a week from now. It holds no others: a CA in real use
// keeps its own record and calls [Authority.CreateCRL].
func (ca *Identity) Revoke(reason RevocationReason, certificates ...*Certificate) (*CRL, error) {
	a, err := NewAuthority(ca.Certificate, ca.PrivateKey, nil)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	// The number only has to grow.
	t := &CRLTemplate{ThisUpdate: now, NextUpdate: now.Add(7 * day), Number: big.NewInt(now.Unix())}
	for _, c := range certificates {
		if c == nil || !c.Issuer.Match(ca.Certificate.Subject) {
			return nil, refuse("issuer", "the certificate was not issued by this CA")
		}
		if _, err := c.VerifySignature(ca.Certificate.PublicKey, nil); err != nil {
			return nil, err
		}
		t.Entries = append(t.Entries, RevocationEntry{SerialNumber: c.SerialNumber, RevocationDate: now,
			Reason: reason, HasReason: reason != ReasonUnspecified})
	}
	return a.CreateCRL(t)
}

// NewRequest makes a key and a request that asks for the names, the first of
// which is also the common name.
func NewRequest(names ...string) (*CertificateRequest, crypto.Signer, error) {
	if len(names) == 0 {
		return nil, nil, refuse("names", "a request needs a name")
	}
	key, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	subject, err := commonName(names[0])
	if err != nil {
		return nil, nil, err
	}
	san, err := SubjectAltNameExtension(NamesOf(names...))
	if err != nil {
		return nil, nil, err
	}
	r, err := CreateRequest(&RequestTemplate{Subject: subject, Extensions: Extensions{san}}, key, nil)
	if err != nil {
		return nil, nil, err
	}
	return r, key, nil
}
