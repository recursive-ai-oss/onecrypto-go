package bench

import (
	"crypto"
	"crypto/x509"
	"sync"
	"testing"

	gopkcs12 "software.sslmate.com/src/go-pkcs12"

	"recursiveai.org/go/onecrypto/pkcs12"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

type chain struct{ root, intermediate, leaf identity }

func newChain(key func() crypto.Signer) chain {
	root := issue("Root", key(), nil, true, x509.KeyUsageCertSign)
	intermediate := issue("Intermediate", key(), &root, true, x509.KeyUsageCertSign)
	leaf := issue("leaf.example.org", key(), &intermediate, false, x509.KeyUsageDigitalSignature, x509.ExtKeyUsageServerAuth)
	return chain{root, intermediate, leaf}
}

var chains = sync.OnceValue(func() map[string]chain {
	return map[string]chain{
		"p256":    newChain(func() crypto.Signer { return ecKey() }),
		"rsa2048": newChain(func() crypto.Signer { return rsaKey() }),
	}
})

// validators returns both libraries' path validation of one chain, without
// revocation, which crypto/x509 does not check.
func validators(c chain) (mine, other func() error) {
	parse := func(id identity) *pkix.Certificate { return must(pkix.ParseCertificate(id.cert.Raw, nil)) }
	options := &validate.Options{
		Anchors:       validate.Anchors(parse(c.root)),
		Intermediates: []*pkix.Certificate{parse(c.intermediate)},
		Revocation:    validate.RequireNone,
	}
	leaf := parse(c.leaf)
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(c.root.cert)
	intermediates.AddCert(c.intermediate.cert)
	return func() error {
			report, err := validate.Validate(leaf, options)
			if err != nil {
				return err
			}
			return report.Err()
		}, func() error {
			_, err := c.leaf.cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates})
			return err
		}
}

func TestCertificates(t *testing.T) {
	for name, c := range chains() {
		mine, err := pkix.ParseCertificate(c.leaf.cert.Raw, nil)
		ok(t, name, err)
		same(t, "signed part", mine.RawTBS, c.leaf.cert.RawTBSCertificate)
		if mine.SerialNumber.Cmp(c.leaf.cert.SerialNumber) != 0 {
			t.Fatal("serial numbers differ")
		}
		a, b := validators(c)
		ok(t, name+" our validation", a())
		ok(t, name+" crypto/x509 validation", b())
	}
}

func BenchmarkCertificates(b *testing.B) {
	for _, name := range []string{"p256", "rsa2048"} {
		c := chains()[name]
		raw := c.leaf.cert.Raw
		versus(b, name+"-parse", len(raw),
			side{ours, func() error { _, err := pkix.ParseCertificate(raw, nil); return err }},
			side{"stdlib", func() error { _, err := x509.ParseCertificate(raw); return err }},
		)
		mine, other := validators(c)
		versus(b, name+"-validate", 0, side{ours, mine}, side{"stdlib", other})
	}
}

const password = "correct horse battery staple"

// pkcs12Files are one key and certificate as each library writes them by
// default, AES-256 and SHA-256 in both.
var pkcs12Files = sync.OnceValue(func() map[string][]byte {
	id := rsaID()
	return map[string][]byte{
		"ourfile":      must(pkcs12.Marshal(id.key, id.cert, nil, []byte(password))),
		"gopkcs12file": must(gopkcs12.Modern.Encode(id.key, id.cert, nil, password)),
	}
})

var pkcs12Names = []string{"ourfile", "gopkcs12file"}

func TestPKCS12(t *testing.T) {
	for _, name := range pkcs12Names {
		file := pkcs12Files()[name]
		mine, err := pkcs12.Parse(file, []byte(password), nil)
		ok(t, name+" our read", err)
		key, cert, err := gopkcs12.Decode(file, password)
		ok(t, name+" go-pkcs12 read", err)
		if len(mine.Keys) != 1 || len(mine.Certificates) != 1 || !rsaKey().Equal(key) {
			t.Fatalf("%s: wrong content", name)
		}
		same(t, name, cert.Raw, rsaID().cert.Raw)
	}
}

// Reading time is mostly the iteration count each writer chose, so each file is
// read by both and only times for the same file are compared.
func BenchmarkPKCS12(b *testing.B) {
	for _, name := range pkcs12Names {
		file := pkcs12Files()[name]
		versus(b, "read-"+name, 0,
			side{ours, func() error { _, err := pkcs12.Parse(file, []byte(password), nil); return err }},
			side{"gopkcs12", func() error { _, _, err := gopkcs12.Decode(file, password); return err }},
		)
	}
}
