package inventory

import (
	"bytes"
	"crypto"
	"crypto/mlkem"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"slices"

	"recursiveai.org/go/onecrypto"
	ourmlkem "recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

const (
	keySuffix = ".key"
	// sameSuffix stands for the input's own extension.
	sameSuffix = "*"
)

// newKey generates the replacement for a signing or a decryption key, and
// returns it with its public half.
func (f *fixer) newKey(encrypts bool) (crypto.PrivateKey, crypto.PublicKey, error) {
	p := f.policy.Clone()
	if f.q.Target != "" {
		t := targets[f.q.Target]
		if t.encrypts != encrypts {
			return nil, nil, refuse(UnsupportedTarget, string(f.q.Target)+" does not serve what the old key is for")
		}
		p.NewSignature, p.NewKEM = t.alg, t.alg
	}
	var key crypto.PrivateKey
	var err error
	if encrypts {
		key, err = p.NewDecryptionKey()
	} else {
		key, err = p.NewSigningKey()
	}
	if err != nil {
		return nil, nil, &FixError{UnsupportedTarget, err}
	}
	var public crypto.PublicKey
	switch k := key.(type) {
	case *mlkem.DecapsulationKey768:
		public = k.EncapsulationKey()
	case *mlkem.DecapsulationKey1024:
		public = k.EncapsulationKey()
	case *ourmlkem.DecapsulationKey:
		public = k.EncapsulationKey()
	case interface{ Public() crypto.PublicKey }:
		public = k.Public()
	}
	name := p.NewSignature
	if encrypts {
		name = p.NewKEM
	}
	f.say("new " + string(name) + " key")
	return key, public, nil
}

var (
	oidSubjectKeyID   = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidKeyUsage       = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidAuthorityKeyID = asn1.ObjectIdentifier{2, 5, 29, 35}
)

// renewed are the extensions that belong to the old key or the old issuer
// (RFC 5280 4.2; RFC 6962 3.3).
var renewed = []asn1.ObjectIdentifier{
	oidSubjectKeyID, oidAuthorityKeyID,
	{2, 5, 29, 31}, {2, 5, 29, 46}, // CRL distribution points, freshest CRL
	{1, 3, 6, 1, 5, 5, 7, 1, 1},                                            // authority information access
	{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, {1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, // certificate transparency
}

// carried returns the extensions of the old certificate or request that go
// into the new one, with the key usage fitted to the new key.
func (f *fixer) carried(old pkix.Extensions, encrypts bool) (pkix.Extensions, error) {
	var out pkix.Extensions
	for _, x := range old {
		switch {
		case slices.ContainsFunc(renewed, x.ID.Equal):
			if !x.ID.Equal(oidSubjectKeyID) && !x.ID.Equal(oidAuthorityKeyID) {
				f.say("left out extension " + x.ID.String() + ", which the issuer writes")
			}
			continue
		case x.ID.Equal(oidKeyUsage):
			usage, _, err := old.KeyUsage()
			if err != nil {
				return nil, &FixError{UnsupportedInput, err}
			}
			if encrypts {
				// RFC 9935 5: a KEM key may only encipher keys.
				usage = x509.KeyUsageKeyEncipherment
			} else if usage &= x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment |
				x509.KeyUsageCertSign | x509.KeyUsageCRLSign; usage == 0 {
				usage = x509.KeyUsageDigitalSignature
			}
			if x, err = pkix.KeyUsageExtension(usage); err != nil {
				return nil, failed(UnsupportedInput, err)
			}
		}
		out = append(out, x)
		f.say("carried extension " + x.ID.String())
	}
	return out, nil
}

func (f *fixer) signatureOptions() *pkix.SignatureOptions {
	return &pkix.SignatureOptions{Policy: f.policy}
}

// loadCA reads the certificate and key of the CA the request names.
func (f *fixer) loadCA() (*pkix.Certificate, crypto.Signer, error) {
	if f.q.CACertificate == "" || f.q.CAKey == "" {
		return nil, nil, refuse(MissingInput, "a CA takes both its certificate and its key")
	}
	data, err := f.read(f.q.CACertificate)
	if err != nil {
		return nil, nil, err
	}
	ca, err := pkix.ParseCertificate(derOf(data, "CERTIFICATE"))
	if err != nil {
		return nil, nil, &FixError{UnsupportedInput, err}
	}
	key, _, err := f.signer(f.q.CAKey)
	if err != nil {
		return nil, nil, err
	}
	if !samePublic(ca.PublicKey, key.Public()) {
		return nil, nil, refuse(WrongKey, "the CA key is not that of the CA certificate")
	}
	if bc, err := ca.Extensions.BasicConstraints(); err != nil || bc == nil {
		return nil, nil, refuse(UnsupportedInput, "the CA certificate is not that of a CA")
	}
	return ca, key, nil
}

func samePublic(info pkix.PublicKeyInfo, pub crypto.PublicKey) bool {
	other, err := pkix.NewPublicKeyInfo(pub)
	return err == nil && bytes.Equal(other.PublicKey, info.PublicKey)
}

func (f *fixer) reissue(data []byte) error {
	if b, _ := pem.Decode(data); b != nil {
		switch b.Type {
		case "CERTIFICATE":
			return f.reissueCertificate(b.Bytes)
		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			return f.reissueRequest(b.Bytes)
		}
		return f.reissueKey(data)
	}
	if _, err := pkix.ParseCertificate(data); err == nil {
		return f.reissueCertificate(data)
	}
	if _, err := pkix.ParseRequest(data); err == nil {
		return f.reissueRequest(data)
	}
	return f.reissueKey(data)
}

func (f *fixer) reissueKey(data []byte) error {
	old, protected, err := f.privateKey(data)
	if err != nil {
		return err
	}
	encrypts := f.q.Target != "" && targets[f.q.Target].encrypts
	if s, ok := old.(crypto.Signer); !ok {
		encrypts = true
	} else if _, rsa := s.Public().(interface{ Size() int }); !rsa && encrypts {
		return refuse(UnsupportedTarget, "a signing key cannot become a decryption key")
	}
	key, _, err := f.newKey(encrypts)
	if err != nil {
		return err
	}
	return f.addKey(sameSuffix, key, protected)
}

func (f *fixer) reissueRequest(data []byte) error {
	old, err := pkix.ParseRequest(data)
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	extensions, err := f.carried(old.Extensions, false)
	if err != nil {
		return err
	}
	key, _, err := f.newKey(false)
	if err != nil {
		return err
	}
	return f.request(old.Subject, extensions, key, false)
}

// request writes a PKCS #10 request (RFC 2986) and its key.
func (f *fixer) request(subject pkix.Name, extensions pkix.Extensions, key crypto.PrivateKey, protected bool) error {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return refuse(UnsupportedTarget, "the new key cannot sign a request")
	}
	r, err := pkix.CreateRequest(&pkix.RequestTemplate{Subject: subject, Extensions: extensions}, signer, f.signatureOptions())
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	f.add(sameSuffix, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: r.Raw}), false)
	return f.addKey(keySuffix, key, protected)
}

func (f *fixer) reissueCertificate(data []byte) error {
	old, err := pkix.ParseCertificate(data)
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	encrypts := usageOfCertificate(old) == Encryption
	extensions, err := f.carried(old.Extensions, encrypts)
	if err != nil {
		return err
	}
	bc, err := old.Extensions.BasicConstraints()
	if err != nil {
		return &FixError{UnsupportedInput, err}
	}
	isCA := bc != nil && bc.CA
	if isCA {
		f.say("the new certificate is a CA certificate")
	}
	var ca *pkix.Certificate
	var caKey crypto.Signer
	if f.q.CACertificate != "" || f.q.CAKey != "" {
		if ca, caKey, err = f.loadCA(); err != nil {
			return err
		}
		// What goes into the new certificate comes from the old one. For
		// the power to issue, that needs more than the file's say-so.
		if isCA {
			if _, err := old.VerifySignature(ca.PublicKey, &pkix.VerifyOptions{Policy: policy.Permissive(), At: f.q.Time}); err != nil {
				if f.q.Force == "" {
					return refuse(InvalidOriginal, "a CA certificate that this CA did not issue is reissued only when forced")
				}
				f.say("forced: " + f.q.Force)
			}
		}
	}
	key, public, err := f.newKey(encrypts)
	if err != nil {
		return err
	}
	// Without a CA, only a certificate that signed itself can be made again.
	if ca == nil && !old.SelfSigned() {
		if encrypts {
			f.say("no request is written: a KEM key cannot sign one, so enrol its public key with a protocol that proves possession another way")
			return f.addKey(keySuffix, key, false)
		}
		return f.request(old.Subject, extensions, key, false)
	}
	info, err := pkix.NewPublicKeyInfo(public)
	if err != nil {
		return failed(UnsupportedTarget, err)
	}
	lifetime := old.NotAfter.Sub(old.NotBefore)
	t := &pkix.CertificateTemplate{Subject: old.Subject, PublicKey: info, NotBefore: f.q.Time,
		NotAfter: f.q.Time.Add(lifetime), Extensions: extensions}
	if ca != nil && t.NotAfter.After(ca.NotAfter) {
		t.NotAfter = ca.NotAfter
		f.say("the validity is shortened to end with the CA certificate")
	}
	signer := caKey
	if ca == nil {
		s, ok := key.(crypto.Signer)
		if !ok {
			return refuse(UnsupportedTarget, "the new key cannot sign its own certificate")
		}
		signer = s
		f.say("the new certificate is self-signed: whoever relies on it has to trust it directly")
	}
	c, err := pkix.CreateCertificate(t, ca, signer, f.signatureOptions())
	if err != nil {
		if errors.Is(err, onecrypto.ErrPolicy) {
			return &FixError{UnsupportedInput, err}
		}
		return failed(UnsupportedTarget, err)
	}
	f.say("the old certificate stays valid until it expires or is revoked")
	f.add(sameSuffix, c.PEM(), false)
	return f.addKey(keySuffix, key, false)
}
