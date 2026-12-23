package validate_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
)

func TestSystemAnchors(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the system roots can only be replaced on Linux")
	}
	system, private := newChain(t), newChain(t)
	file := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(file, system.ca.Certificate.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	// crypto/x509 reads these once, so no earlier test may load the pool.
	t.Setenv("SSL_CERT_FILE", file)
	t.Setenv("SSL_CERT_DIR", t.TempDir())

	o := &validate.Options{Time: time.Now(), AllowUnknownRevocation: true}
	found, err := validate.SystemAnchors(system.leaf.Certificate, o)
	if err != nil || len(found) != 1 {
		t.Fatalf("system chain: %d anchors, %v", len(found), err)
	}
	o.Anchors = found
	if _, err := validate.Validate(system.leaf.Certificate, o); err != nil {
		t.Error(err)
	}
	// Finding the root is no verdict: the validation still applies its own
	// rules.
	o.ServerName = "mail.example.com"
	if _, err := validate.Validate(system.leaf.Certificate, o); err == nil {
		t.Error("accepted for another host")
	}

	for name, o := range map[string]*validate.Options{
		"private chain": nil,
		"wrong purpose": {ExtKeyUsage: []int{1, 3, 6, 1, 5, 5, 7, 3, 4}},
		"expired":       {Time: time.Now().AddDate(30, 0, 0)},
	} {
		target := system.leaf.Certificate
		if o == nil {
			target = private.leaf.Certificate
		}
		if found, err := validate.SystemAnchors(target, o); err != nil || len(found) != 0 {
			t.Errorf("%s: %d anchors, %v", name, len(found), err)
		}
	}
	if _, err := validate.SystemAnchors(nil, nil); err == nil {
		t.Error("no certificate")
	}
}

func ExampleSystemAnchors() {
	ca, err := pkix.CreateCA("Private Root")
	if err != nil {
		log.Fatal(err)
	}
	server, err := ca.IssueTLSServer("intranet.example")
	if err != nil {
		log.Fatal(err)
	}
	options := &validate.Options{Anchors: validate.Anchors(ca.Certificate), ServerName: "intranet.example", AllowUnknownRevocation: true}
	// The private root, and whatever roots of the system fit: none here.
	system, err := validate.SystemAnchors(server.Certificate, options)
	if err != nil {
		log.Fatal(err)
	}
	options.Anchors = append(options.Anchors, system...)
	report, err := validate.Validate(server.Certificate, options)
	fmt.Println(len(system), report.Verdict, err)
	// Output: 0 valid <nil>
}

func authority(t testing.TB, ca *pkix.Identity) (*ecdsa.PrivateKey, *pkix.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := pkix.NewPublicKeyInfo(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	usage, err := pkix.KeyUsageExtension(x509.KeyUsageCRLSign)
	if err != nil {
		t.Fatal(err)
	}
	c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: ca.Certificate.Subject, PublicKey: public, Extensions: pkix.Extensions{usage},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
	}, ca.Certificate, ca.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	return key, c
}

// Two certificates that sign lists under the CA's name cannot establish each
// other when the CA's own list is withheld.
func TestSignersDoNotVouchForEachOther(t *testing.T) {
	c := newChain(t)
	keyA, a := authority(t, c.ca)
	keyB, b := authority(t, c.ca)
	list := func(issuer *pkix.Certificate, key *ecdsa.PrivateKey, number int64) *pkix.CRL {
		l, err := pkix.CreateCRL(&pkix.CRLTemplate{
			ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour), Number: big.NewInt(number),
		}, issuer, key, nil)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	fromA, fromB := list(a, keyA, 1), list(b, keyB, 2)
	own, err := c.ca.Revoke(pkix.ReasonUnspecified)
	if err != nil {
		t.Fatal(err)
	}
	o := c.options()
	o.Intermediates, o.Revocation = []*pkix.Certificate{a, b}, validate.RequireAll
	for _, lists := range [][]*pkix.CRL{{fromA, fromB}, {fromB, fromA}} {
		o.CRLs = lists
		if r, _ := validate.Validate(c.leaf.Certificate, o); r.Revocation != validate.RevocationUnknown || r.Verdict == validate.Valid {
			t.Error("without the CA's list:", r.Revocation, r.Verdict)
		}
	}
	// With it, the other signers may speak.
	o.CRLs = []*pkix.CRL{fromA, own}
	if r, err := validate.Validate(c.leaf.Certificate, o); err != nil || r.Revocation != validate.RevocationGood {
		t.Error("with the CA's list:", r.Revocation, err)
	}
}

func TestFreshnessAndLaterRevocation(t *testing.T) {
	c := newChain(t)
	list, err := c.ca.Revoke(pkix.ReasonUnspecified)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := c.ca.Revoke(pkix.ReasonKeyCompromise, c.leaf.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	o := c.options()
	o.Revocation, o.CRLs, o.DataTime = validate.RequireAll, []*pkix.CRL{list}, now.AddDate(0, 2, 0)
	check := func(name string, want validate.RevocationStatus) {
		t.Helper()
		if r, _ := validate.Validate(c.leaf.Certificate, o); r.Revocation != want {
			t.Errorf("%s: %v, want %v", name, r.Revocation, want)
		}
	}
	// The list has lapsed by the data time.
	check("current", validate.RevocationUnknown)
	o.Freshness = validate.FreshnessSinceTime
	o.Time = list.ThisUpdate.Add(-time.Second)
	check("issued since the time", validate.RevocationGood)
	o.Time = list.ThisUpdate.Add(time.Second)
	check("issued before the time", validate.RevocationUnknown)
	o.Freshness = validate.FreshnessAny
	check("any age", validate.RevocationGood)

	o.CRLs, o.Time, o.DataTime, o.Freshness = []*pkix.CRL{revoked}, now.Add(-time.Minute), now, validate.FreshnessCurrent
	o.PastTime = true
	check("a compromise reaches back", validate.RevocationRevoked)
	o.PastTimeAllReasons = true
	o.Freshness = validate.FreshnessSinceTime
	check("proven older than the revocation", validate.RevocationGood)
	o.Time = now.Add(time.Minute)
	check("after the revocation", validate.RevocationRevoked)
}
