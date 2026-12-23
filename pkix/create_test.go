package pkix_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

var start = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

func commonName(t testing.TB, s string) pkix.Name {
	n, err := pkix.ParseNameString("CN=" + s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func signers(t testing.TB) map[string]crypto.Signer {
	rsaKey, err1 := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, err2 := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, edKey, err3 := ed25519.GenerateKey(rand.Reader)
	_, ed448Key, err4 := ed448.GenerateKey(rand.Reader)
	bpKey, err5 := brainpool.GenerateKey(brainpool.P256r1(), rand.Reader)
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil {
		t.Fatal(err)
	}
	return map[string]crypto.Signer{"rsa": rsaKey, "ecdsa": ecKey, "ed25519": edKey, "ed448": ed448Key, "brainpool": bpKey}
}

// Every signer makes a CA, a request, a certificate and a list, all of which
// verify here and, where crypto/x509 knows the key, there.
func TestCreateWithEveryKey(t *testing.T) {
	for name, key := range signers(t) {
		t.Run(name, func(t *testing.T) {
			root, err := pkix.CreateRoot(commonName(t, "Root"), key, start, 365, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !root.SelfSigned() || !root.IsDER() {
				t.Fatal("root")
			}
			ca, err := pkix.NewAuthority(root, key, nil)
			if err != nil {
				t.Fatal(err)
			}
			request, err := pkix.CreateRequest(&pkix.RequestTemplate{Subject: commonName(t, "leaf")}, key, nil)
			if err != nil {
				t.Fatal(err)
			}
			issue := &pkix.IssueRequest{Request: request, Profile: pkix.TLSServerProfile(), NotBefore: start,
				Names: pkix.NamesOf("host.example", "192.0.2.7")}
			leaf, err := ca.Issue(issue)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := leaf.VerifySignature(root.PublicKey, nil); err != nil {
				t.Fatal(err)
			}
			list, err := ca.CreateCRL(&pkix.CRLTemplate{ThisUpdate: start, NextUpdate: start.Add(time.Hour), Number: leaf.SerialNumber,
				Entries: []pkix.RevocationEntry{{SerialNumber: leaf.SerialNumber, RevocationDate: start, Reason: pkix.ReasonSuperseded, HasReason: true}}})
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := list.Lookup(leaf.Issuer, leaf.SerialNumber); !ok {
				t.Fatal("not listed")
			}

			// Two steps give a certificate the same way, and a state completes
			// only as what it is, with the right signature.
			prepared, err := ca.PrepareIssue(issue)
			if err != nil {
				t.Fatal(err)
			}
			state, err := prepared.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			restored, err := pkix.ParsePrepared(state)
			if err != nil {
				t.Fatal(err)
			}
			signature, err := key.Sign(rand.Reader, restored.ToSign(), restored.SignerOpts())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := restored.CompleteCertificate(signature); err != nil {
				t.Fatal(err)
			}
			if _, err := restored.CompleteCRL(signature); !errors.Is(err, onecrypto.ErrFormat) {
				t.Fatal("completed as a list:", err)
			}
			signature[len(signature)/2] ^= 1
			if _, err := restored.CompleteCertificate(signature); err == nil {
				t.Fatal("altered signature accepted")
			}

			if name == "ed448" || name == "brainpool" {
				return
			}
			stdRoot, err1 := root.X509()
			stdLeaf, err2 := leaf.X509()
			stdList, err3 := x509.ParseRevocationList(list.Raw)
			stdRequest, err4 := x509.ParseCertificateRequest(request.Raw)
			if err := errors.Join(err1, err2, err3, err4); err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(stdRoot)
			if _, err := stdLeaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "host.example", CurrentTime: start.Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(stdList.CheckSignatureFrom(stdRoot), stdRequest.CheckSignature()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRefusals(t *testing.T) {
	keys := signers(t)
	key, other := keys["ecdsa"], keys["ed25519"]
	root, err := pkix.CreateRoot(commonName(t, "Root"), key, start, 365, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pkix.NewAuthority(root, other, nil); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Fatal(err)
	}
	lenient := policy.Standard()
	lenient.Rules[policy.SHA1] = policy.Rule{New: policy.Accepted, Existing: policy.Accepted}
	rsaKey := keys["rsa"]
	_, err = pkix.CreateRequest(&pkix.RequestTemplate{}, rsaKey, &pkix.SignatureOptions{Hash: crypto.SHA1, Policy: lenient})
	if !errors.Is(err, onecrypto.ErrPolicy) {
		t.Fatal("SHA-1:", err)
	}
	ca, err := pkix.NewAuthority(root, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	request, err := pkix.CreateRequest(&pkix.RequestTemplate{Subject: commonName(t, "x")}, other, nil)
	if err != nil {
		t.Fatal(err)
	}
	for rule, r := range map[string]pkix.IssueRequest{
		"names":       {Names: pkix.NamesOf("a b")},
		"validity":    {Names: pkix.NamesOf("host.example"), Days: 101},
		"path-length": {Names: pkix.NamesOf("host.example"), PathLen: new(int)},
	} {
		r.Request, r.Profile, r.NotBefore = request, pkix.TLSServerProfile(), start.AddDate(0, 3, 0)
		_, err := ca.Issue(&r)
		var refused *pkix.IssuanceError
		if !errors.As(err, &refused) || refused.Rule != rule || !errors.Is(err, onecrypto.ErrPolicy) {
			t.Error(rule, err)
		}
	}
	// An altered request proves nothing about the key.
	raw := bytes.Clone(request.Raw)
	raw[len(raw)-1] ^= 1
	altered, err := pkix.ParseRequest(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ca.Issue(&pkix.IssueRequest{Request: altered, Profile: pkix.TLSClientProfile(), NotBefore: start})
	var refused *pkix.IssuanceError
	if !errors.As(err, &refused) || refused.Rule != "csr-signature" {
		t.Fatal(err)
	}
}

func TestAttributeCertificate(t *testing.T) {
	key := signers(t)["ecdsa"]
	root, err := pkix.CreateRoot(commonName(t, "Root"), key, start, 365, nil)
	if err != nil {
		t.Fatal(err)
	}
	template := &pkix.AttributeCertificateTemplate{
		Holder:    pkix.Holder{BaseCertificateID: &pkix.IssuerSerial{Issuer: []pkix.GeneralName{{Kind: pkix.DirectoryName, Directory: root.Issuer}}, SerialNumber: root.SerialNumber}},
		NotBefore: start, NotAfter: start.Add(time.Hour),
		Attributes: []pkix.Attribute{{Type: []int{2, 5, 4, 72}, Values: [][]byte{{0x30, 0}}}},
	}
	a, err := pkix.CreateAttributeCertificate(template, root, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.VerifySignature(root.PublicKey, nil); err != nil {
		t.Fatal(err)
	}
	if a.Holder.BaseCertificateID.SerialNumber.Cmp(root.SerialNumber) != 0 || !a.Issuer[0].Directory.Match(root.Subject) || len(a.Attributes) != 1 {
		t.Fatal(a)
	}
	for i := range len(a.Raw) {
		if _, err := pkix.ParseAttributeCertificate(a.Raw[:i], nil); !errors.Is(err, onecrypto.ErrFormat) {
			t.Fatal(i, err)
		}
	}
}

func FuzzParseRequest(f *testing.F) {
	_, key, _ := ed25519.GenerateKey(nil)
	r, err := pkix.CreateRequest(&pkix.RequestTemplate{Subject: commonName(f, "a"), Extensions: pkix.Extensions{pkix.OCSPNoCheckExtension()}}, key, nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(r.Raw)
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := pkix.ParseRequest(data, nil)
		if err != nil {
			return
		}
		r.VerifySignature(nil)
		readAll(r.Extensions)
		if _, err := pkix.ParseRequest(r.Raw, nil); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzParseAttributeCertificate(f *testing.F) {
	f.Add([]byte{0x30, 0})
	_, key, _ := ed25519.GenerateKey(nil)
	root, err := pkix.CreateRoot(commonName(f, "a"), key, start, 1, nil)
	if err != nil {
		f.Fatal(err)
	}
	a, err := pkix.CreateAttributeCertificate(&pkix.AttributeCertificateTemplate{Holder: pkix.Holder{EntityName: pkix.NamesOf("a")},
		NotBefore: start, NotAfter: start, Attributes: []pkix.Attribute{{Type: []int{2, 5, 4, 72}}}}, root, key, nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(a.Raw)
	f.Fuzz(func(t *testing.T, data []byte) {
		if a, err := pkix.ParseAttributeCertificate(data, nil); err == nil {
			readAll(a.Extensions)
			if _, err := pkix.ParseAttributeCertificate(a.Raw, nil); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func FuzzParsePrepared(f *testing.F) {
	_, key, _ := ed25519.GenerateKey(nil)
	spki, err := pkix.NewPublicKeyInfo(key.Public())
	if err != nil {
		f.Fatal(err)
	}
	p, err := pkix.PrepareRequest(&pkix.RequestTemplate{}, spki, nil)
	if err != nil {
		f.Fatal(err)
	}
	state, _ := p.MarshalBinary()
	f.Add(state)
	f.Fuzz(func(t *testing.T, data []byte) {
		if p, err := pkix.ParsePrepared(data); err == nil {
			p.ToSign()
			state, err := p.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pkix.ParsePrepared(state); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func FuzzParseNameString(f *testing.F) {
	f.Add(`CN=a\,b+UID=#0c0161, O=\20x\ ,1.2.3=y`)
	f.Fuzz(func(t *testing.T, s string) {
		n, err := pkix.ParseNameString(s)
		if err != nil {
			return
		}
		again, err := pkix.ParseNameString(n.String())
		if err != nil || !again.Match(n) {
			t.Fatalf("%q became %q: %v", s, n.String(), err)
		}
	})
}

func FuzzParseGeneralName(f *testing.F) {
	f.Add([]byte{0x82, 1, 'a'})
	f.Fuzz(func(t *testing.T, data []byte) {
		g, err := pkix.ParseGeneralName(data)
		if err != nil {
			return
		}
		raw, err := g.Encode()
		if err != nil {
			return
		}
		if _, err := pkix.ParseGeneralName(raw); err != nil {
			t.Fatal(err)
		}
	})
}

func ExampleAuthority_Issue() {
	_, caKey, _ := ed25519.GenerateKey(nil)
	_, hostKey, _ := ed25519.GenerateKey(nil)
	name, _ := pkix.ParseNameString("CN=Example CA,O=Example")
	root, err := pkix.CreateRoot(name, caKey, start, 3650, nil)
	if err != nil {
		panic(err)
	}
	ca, err := pkix.NewAuthority(root, caKey, nil)
	if err != nil {
		panic(err)
	}
	request, err := pkix.CreateRequest(&pkix.RequestTemplate{}, hostKey, nil)
	if err != nil {
		panic(err)
	}
	leaf, err := ca.Issue(&pkix.IssueRequest{Request: request, Profile: pkix.TLSServerProfile(), NotBefore: start,
		Names: pkix.NamesOf("www.example.org")})
	if err != nil {
		panic(err)
	}
	names, _ := leaf.Extensions.SubjectAltNames()
	fmt.Println(leaf.Issuer, names[0].Text, leaf.NotAfter.Format(time.DateOnly))
	// Output: CN=Example CA,O=Example www.example.org 2027-07-19
}

func ExampleNewCA() {
	ca, err := pkix.NewCA("Development CA")
	if err != nil {
		panic(err)
	}
	server, err := ca.IssueTLSServer("localhost", "127.0.0.1")
	if err != nil {
		panic(err)
	}
	_, err = server.Certificate.VerifySignature(ca.Certificate.PublicKey, nil)
	fmt.Println(server.Certificate.Subject, err)
	// Output: CN=localhost <nil>
}

func ExampleCreateRequest() {
	_, key, _ := ed25519.GenerateKey(nil)
	names, err := pkix.SubjectAltNameExtension(pkix.NamesOf("example.org"))
	if err != nil {
		panic(err)
	}
	subject, _ := pkix.ParseNameString("CN=example.org")
	request, err := pkix.CreateRequest(&pkix.RequestTemplate{Subject: subject, Extensions: pkix.Extensions{names}}, key, nil)
	if err != nil {
		panic(err)
	}
	_, err = request.VerifySignature(nil)
	fmt.Println(request.Subject, err)
	// Output: CN=example.org <nil>
}

// A state edited to ask for a SHA-1 signature is refused.
func TestPreparedWeakHash(t *testing.T) {
	key := signers(t)["rsa"]
	spki, err := pkix.NewPublicKeyInfo(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	p, err := pkix.PrepareRequest(&pkix.RequestTemplate{}, spki, nil)
	if err != nil {
		t.Fatal(err)
	}
	state, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// sha256WithRSAEncryption becomes sha1WithRSAEncryption.
	sha256RSA := []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b}
	altered := bytes.Replace(state, sha256RSA, append(sha256RSA[:8:8], 5), 1)
	if _, err := pkix.ParsePrepared(altered); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Fatal(err)
	}
}

// The Standard policy ends SHA-1 on certificates with 2016, earlier than
// elsewhere, for a caller that says it is checking a certificate. testdata/sha1-root.pem is a self-signed certificate made with
// openssl req -x509 -sha1.
func TestVerifySignatureSHA1CutOff(t *testing.T) {
	data, err := os.ReadFile("testdata/sha1-root.pem")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pkix.FromPEMOrDER(data, "CERTIFICATE")
	if err != nil {
		t.Fatal(err)
	}
	root, err := pkix.ParseCertificate(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	at := func(year int) *pkix.VerifyOptions {
		return &pkix.VerifyOptions{Time: time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC), PKI: true}
	}
	if _, err := root.VerifySignature(root.PublicKey, at(2026)); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error("2026:", err)
	}
	if _, err := root.VerifySignature(root.PublicKey, at(2010)); err != nil {
		t.Error("2010:", err)
	}
	plain := at(2026)
	plain.PKI = false
	if info, err := root.VerifySignature(root.PublicKey, plain); err != nil || len(info.Flagged) == 0 {
		t.Error("without PKI:", err, info.Flagged)
	}
	permissive := at(2026)
	permissive.Policy = policy.Permissive()
	if _, err := root.VerifySignature(root.PublicKey, permissive); err != nil {
		t.Error("permissive:", err)
	}
}
