package cms_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

func TestBothCertificateForms(t *testing.T) {
	id := identities()["p256"]
	p, err := pkix.FromX509(id.cert)
	if err != nil {
		t.Fatal(err)
	}
	both := id.signer()
	both.PKIXCertificate = p
	chains := id.signer()
	chains.Chain, chains.PKIXChain = []*x509.Certificate{id.cert}, []*pkix.Certificate{p}
	for name, s := range map[string]cms.Signer{"signer": both, "chain": chains} {
		if _, err := cms.SignBytes(nil, []cms.Signer{s}, &cms.SignOptions{NoCertificates: true}); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, err)
		}
	}
	kek := make([]byte, 32)
	rand.Read(kek)
	to := []cms.Recipient{{Certificate: id.cert, PKIXCertificate: p}}
	if _, err := cms.EncryptBytes(nil, to, nil); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("recipient:", err)
	}
	msg, err := cms.EncryptBytes([]byte("x"), []cms.Recipient{{KEK: kek, KeyID: []byte{1}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := []cms.RecipientKey{{Certificate: id.cert, PKIXCertificate: p, KEK: kek}}
	if _, _, err := cms.DecryptBytes(msg, keys, cbc); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("recipient key:", err)
	}
	// A certificate given in the second form signs and verifies.
	only := cms.Signer{PKIXCertificate: p, Key: id.key}
	signed, err := cms.SignBytes([]byte("x"), []cms.Signer{only}, &cms.SignOptions{NoCertificates: true})
	if err != nil {
		t.Fatal(err)
	}
	opts := &cms.VerifyOptions{SignatureOnly: true, PKIXCertificates: []*pkix.Certificate{p}}
	if got, _, err := cms.VerifyBytes(signed, opts); err != nil || !bytes.Equal(got, []byte("x")) {
		t.Error(err)
	}
	opts.Certificates = []*x509.Certificate{id.cert}
	if _, _, err := cms.VerifyBytes(signed, opts); !errors.Is(err, onecrypto.ErrFormat) {
		t.Error("verify options:", err)
	}
}

// crypto/x509 cannot hold a Brainpool certificate: it is given in pkix form.
func TestBrainpoolPKIXCertificate(t *testing.T) {
	for _, name := range []string{"bp256", "bp384", "bp512"} {
		c, err := pkix.ParseCertificate(read(t, "curves/"+name+".cer"), nil)
		if err != nil {
			t.Fatal(err)
		}
		key := curveKey(t, name)
		msg, err := cms.EncryptBytes([]byte(name), []cms.Recipient{{PKIXCertificate: c}}, nil)
		if err != nil {
			t.Fatal(name, err)
		}
		got, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{{PKIXCertificate: c, Key: key}}, cbc)
		if err != nil || string(got) != name {
			t.Error(name, "decrypt:", err)
		}
		signer := cms.Signer{PKIXCertificate: c, Key: key.(crypto.Signer)}
		prepared, err := cms.Prepare(bytes.NewReader(got), []cms.Signer{signer}, nil)
		if err != nil {
			t.Fatal(name, err)
		}
		state, err := prepared.MarshalBinary()
		if err != nil {
			t.Fatal(name, err)
		}
		if _, err := cms.ParsePrepared(state, policy.Limits{}); err != nil {
			t.Error(name, "state:", err)
		}
		signed, err := cms.SignBytes(got, []cms.Signer{signer}, nil)
		if err != nil {
			t.Fatal(name, err)
		}
		if _, _, err := cms.VerifyBytes(signed, sigOnly); err != nil {
			t.Error(name, "verify:", err)
		}
	}
}
