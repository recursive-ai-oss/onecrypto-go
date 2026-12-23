package trustlist_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/ades/trustlist"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

const (
	base     = "http://uri.etsi.org/TrstSvc/TrustedList/"
	listURL  = "https://lists.example/lu.xml"
	lotlType = trustlist.TypeListOfLists
)

func b64(c *pkix.Certificate) string { return base64.StdEncoding.EncodeToString(c.Raw) }

func scheme(territory, listType, pointers, next string) string {
	return `<SchemeInformation><TSLVersionIdentifier>6</TSLVersionIdentifier><TSLSequenceNumber>1</TSLSequenceNumber>` +
		`<TSLType>` + listType + `</TSLType><SchemeTerritory>` + territory + `</SchemeTerritory>` + pointers +
		`<ListIssueDateTime>2026-01-01T00:00:00Z</ListIssueDateTime><NextUpdate><dateTime>` + next +
		`</dateTime></NextUpdate></SchemeInformation>`
}

func state(c *pkix.Certificate, status, since, extensions string) string {
	return `<ServiceTypeIdentifier>` + trustlist.ServiceCAQC + `</ServiceTypeIdentifier>` +
		`<ServiceName><Name xml:lang="en">CA</Name></ServiceName><ServiceDigitalIdentity><DigitalId><X509Certificate>` +
		b64(c) + `</X509Certificate></DigitalId></ServiceDigitalIdentity><ServiceStatus>` + base + `Svcstatus/` + status +
		`</ServiceStatus><StatusStartingTime>` + since + `</StatusStartingTime><ServiceInformationExtensions>` +
		`<Extension Critical="true"><AdditionalServiceInformation><URI>` + trustlist.ForSignatures +
		`</URI></AdditionalServiceInformation></Extension>` + extensions + `</ServiceInformationExtensions>`
}

func member(current string, history ...string) string {
	s := `<TSPService><ServiceInformation>` + current + `</ServiceInformation><ServiceHistory>`
	for _, h := range history {
		s += `<ServiceHistoryInstance>` + h + `</ServiceHistoryInstance>`
	}
	return `<TrustServiceProviderList><TrustServiceProvider><TSPServices>` + s +
		`</ServiceHistory></TSPService></TSPServices></TrustServiceProvider></TrustServiceProviderList>`
}

func sign(t testing.TB, signer *pkix.Identity, body string) []byte {
	t.Helper()
	c, err := signer.Certificate.X509()
	if err != nil {
		t.Fatal(err)
	}
	out, err := xmldsig.Sign([]byte(`<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">`+body+`</TrustServiceStatusList>`),
		xmldsig.Signer{Key: signer.PrivateKey, Certificate: c}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type world struct {
	ca, operator, other *pkix.Identity
	signers             []*x509.Certificate
}

func newWorld(t testing.TB) world {
	t.Helper()
	identity := func(name string) *pkix.Identity {
		id, err := pkix.CreateCA(name)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	w := world{ca: identity("Qualified CA"), operator: identity("Operator"), other: identity("Other")}
	c, err := w.operator.Certificate.X509()
	if err != nil {
		t.Fatal(err)
	}
	w.signers = []*x509.Certificate{c}
	return w
}

func (w world) top(t testing.TB, next string) []byte {
	pointer := `<PointersToOtherTSL><OtherTSLPointer><ServiceDigitalIdentities><ServiceDigitalIdentity><DigitalId><X509Certificate>` +
		b64(w.operator.Certificate) + `</X509Certificate></DigitalId></ServiceDigitalIdentity></ServiceDigitalIdentities>` +
		`<TSLLocation>` + listURL + `</TSLLocation><AdditionalInformation><OtherInformation><SchemeTerritory>LU</SchemeTerritory>` +
		`</OtherInformation></AdditionalInformation></OtherTSLPointer></PointersToOtherTSL>`
	return sign(t, w.operator, scheme("EU", lotlType, pointer, next))
}

func (w world) list(t testing.TB, services string) []byte {
	return sign(t, w.operator, scheme("LU", trustlist.TypeNationalList, "", "2030-01-01T00:00:00Z")+services)
}

func (w world) load(t testing.TB, top, list []byte, change ...func(*trustlist.Options)) (*trustlist.Set, error) {
	o := &trustlist.Options{Signers: w.signers, Time: time.Now()}
	for _, f := range change {
		f(o)
	}
	return trustlist.Load(context.Background(), top, func(_ context.Context, location string) ([]byte, error) {
		if location != listURL {
			return nil, errors.New("unknown location")
		}
		return list, nil
	}, o)
}

var granted = "2016-07-01T00:00:00Z"

func TestLoad(t *testing.T) {
	w := newWorld(t)
	top := w.top(t, "2030-01-01T00:00:00Z")
	good := w.list(t, member(state(w.ca.Certificate, "granted", granted, "")))
	set, err := w.load(t, top, good)
	if err != nil || len(set.Lists) != 1 || !set.Lists[0].Used || set.Lists[0].Signature != trustlist.SignatureValid {
		t.Fatalf("%+v %v", set, err)
	}
	if n := len(set.Anchors(time.Now(), false)); n != 1 {
		t.Error("anchors:", n)
	}

	for name, list := range map[string][]byte{
		"altered":      []byte(strings.Replace(string(good), ">CA<", ">XX<", 1)),
		"foreign key":  sign(t, w.other, scheme("LU", trustlist.TypeNationalList, "", "2030-01-01T00:00:00Z")),
		"unsigned":     []byte(string(good[:strings.Index(string(good), "<ds:Signature")]) + "</TrustServiceStatusList>"),
		"other nation": sign(t, w.operator, scheme("EE", trustlist.TypeNationalList, "", "2030-01-01T00:00:00Z")),
		"not a list":   []byte("<a/>"),
	} {
		set, err := w.load(t, top, list)
		if err != nil || set.Lists[0].Used || set.Lists[0].Err == nil || len(set.Anchors(time.Now(), true)) != 0 {
			t.Error(name, err, set.Lists[0].Used)
		}
	}

	for name, c := range map[string]struct {
		top      []byte
		change   func(*trustlist.Options)
		category error
	}{
		"expired": {w.top(t, "2026-01-02T00:00:00Z"), func(*trustlist.Options) {}, onecrypto.ErrPolicy},
		"altered": {[]byte(strings.Replace(string(top), ">6<", ">5<", 1)), func(*trustlist.Options) {}, onecrypto.ErrTampered},
		"wrong signer": {top, func(o *trustlist.Options) {
			c, _ := w.other.Certificate.X509()
			o.Signers = []*x509.Certificate{c}
		}, onecrypto.ErrTampered},
		"no signer": {top, func(o *trustlist.Options) { o.Signers = nil }, onecrypto.ErrPolicy},
	} {
		set, err := w.load(t, c.top, good, c.change)
		if !errors.Is(err, c.category) || set.ListOfLists.Used || len(set.Lists) != 0 || len(set.Anchors(time.Now(), true)) != 0 {
			t.Error(name, err)
		}
	}

	if _, err := w.load(t, top, good, func(o *trustlist.Options) { o.MaxLists, o.Limits.MaxSize = 1, 100 }); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error("size:", err)
	}
	if _, err := trustlist.Parse(good, trustlist.Limits{MaxCertificates: 1, MaxServices: 1}); err != nil {
		t.Error(err)
	}
	two := w.list(t, member(state(w.ca.Certificate, "granted", granted, ""), state(w.ca.Certificate, "granted", granted, ""),
		state(w.ca.Certificate, "granted", granted, "")))
	if _, err := trustlist.Parse(two, trustlist.Limits{MaxHistory: 1}); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error("history:", err)
	}
}

func TestAnchorsFollowTheStatus(t *testing.T) {
	w := newWorld(t)
	list := w.list(t, member(state(w.ca.Certificate, "withdrawn", "2025-01-01T00:00:00Z", ""),
		state(w.ca.Certificate, "granted", granted, "")))
	set, err := w.load(t, w.top(t, "2030-01-01T00:00:00Z"), list)
	if err != nil {
		t.Fatal(err)
	}
	for at, want := range map[int]int{2015: 0, 2020: 1, 2026: 0} {
		if n := len(set.Anchors(time.Date(at, 1, 1, 0, 0, 0, 0, time.UTC), true)); n != want {
			t.Error(at, n)
		}
	}
}

// qualified issues a certificate with the statements of a qualified one for
// electronic signatures on a qualified device.
func qualified(t testing.TB, ca *pkix.Identity) *pkix.Identity {
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		for _, last := range []int{1, 4} {
			b.Sequence(func(b *der.Builder) { b.OID(asn1.ObjectIdentifier{0, 4, 0, 1862, 1, last}) })
		}
	})
	statements, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := pkix.NewPublicKeyInfo(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	subject, err := pkix.ParseNameString("CN=Signer")
	if err != nil {
		t.Fatal(err)
	}
	c, err := pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: subject, PublicKey: public, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		Extensions: pkix.Extensions{{ID: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}, Value: statements}},
	}, ca.Certificate, ca.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &pkix.Identity{Certificate: c, PrivateKey: key}
}

func TestSignatureQualification(t *testing.T) {
	w := newWorld(t)
	id := qualified(t, w.ca)
	c, err := id.Certificate.X509()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := ades.SignXAdES(context.Background(), []byte(`<a/>`), xmldsig.Signer{Key: id.PrivateKey, Certificate: c}, nil)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := w.ca.Revoke(0)
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		status, since string
		lists         []*pkix.CRL
		indication    ades.Indication
		qualification ades.Qualification
	}{
		"granted":   {"granted", granted, []*pkix.CRL{crl}, ades.TotalPassed, ades.QES},
		"withdrawn": {"withdrawn", "2025-01-01T00:00:00Z", []*pkix.CRL{crl}, ades.Indeterminate, ades.QualificationIndeterminate},
		// Nothing is called qualified without knowing it is not revoked.
		"no revocation data": {"granted", granted, nil, ades.TotalPassed, ades.QualificationIndeterminate},
	} {
		set, err := w.load(t, w.top(t, "2030-01-01T00:00:00Z"), w.list(t, member(state(w.ca.Certificate, test.status, test.since, ""))))
		if err != nil {
			t.Fatal(err)
		}
		// Roots are not used beside trusted lists.
		root, err := w.ca.Certificate.X509()
		if err != nil {
			t.Fatal(err)
		}
		result, _ := ades.VerifyXAdES(signed, &ades.VerifyOptions{TrustedLists: set, Roots: []*x509.Certificate{root}, CRLs: test.lists, AllowUnknownRevocation: true})
		s := result.Signatures[0]
		if s.Indication != test.indication || s.Qualification != test.qualification {
			t.Error(name, s.Indication, s.SubIndication, s.Qualification)
		}
	}
}

func TestQualify(t *testing.T) {
	w := newWorld(t)
	signer := qualified(t, w.ca).Certificate
	qualification := func(qualifier, criteria string) string {
		return `<Extension Critical="true"><Qualifications><QualificationElement><Qualifiers><Qualifier uri="` +
			base + `SvcInfoExt/` + qualifier + `"/></Qualifiers><CriteriaList assert="all">` + criteria +
			`</CriteriaList></QualificationElement></Qualifications></Extension>`
	}
	anyUsage := `<CriteriaList assert="none"><KeyUsage><KeyUsageBit name="keyCertSign">true</KeyUsageBit></KeyUsage></CriteriaList>`
	for name, c := range map[string]struct {
		extensions string
		status     trustlist.Status
		qscd       bool
	}{
		"as the certificate says": {"", trustlist.Qualified, true},
		"no device":               {qualification("QCNoQSCD", anyUsage), trustlist.Qualified, false},
		"not qualified":           {qualification("NotQualified", anyUsage), trustlist.NotQualified, false},
		"criterion not met": {qualification("NotQualified", `<PolicySet><PolicyIdentifier><Identifier>1.2.3</Identifier></PolicyIdentifier></PolicySet>`),
			trustlist.Qualified, true},
		"criterion not understood":   {qualification("NotQualified", `<Surprise/>`), trustlist.Indeterminate, false},
		"unknown critical extension": {`<Extension Critical="true"><Surprise/></Extension>`, trustlist.Indeterminate, false},
	} {
		set, err := w.load(t, w.top(t, "2030-01-01T00:00:00Z"), w.list(t, member(state(w.ca.Certificate, "granted", granted, c.extensions))))
		if err != nil {
			t.Fatal(err)
		}
		q := set.Qualify(signer, time.Now(), nil)
		if q.ESignature != c.status || q.QSCD != c.qscd {
			t.Error(name, q.ESignature, q.QSCD, q.Notes)
		}
	}

	set, err := w.load(t, w.top(t, "2030-01-01T00:00:00Z"), w.list(t, member(state(w.ca.Certificate, "granted", granted, ""))))
	if err != nil {
		t.Fatal(err)
	}
	// A certificate that only bears the listed CA's name is not the CA's.
	impostor, err := pkix.CreateCA("Qualified CA")
	if err != nil {
		t.Fatal(err)
	}
	if q := set.Qualify(qualified(t, impostor).Certificate, time.Now(), nil); q.ESignature != trustlist.NotQualified {
		t.Error("impostor:", q.ESignature)
	}
	// More services than are looked at leave the question open.
	one := member(state(w.ca.Certificate, "granted", granted, ""))
	i, j := strings.Index(one, "<TSPService>"), strings.Index(one, "</TSPService>")+len("</TSPService>")
	many, err := w.load(t, w.top(t, "2030-01-01T00:00:00Z"), w.list(t, one[:i]+strings.Repeat(one[i:j], 65)+one[j:]))
	if err != nil {
		t.Fatal(err)
	}
	if q := many.Qualify(signer, time.Now(), nil); q.ESignature != trustlist.Indeterminate || q.QSCD {
		t.Error("too many services:", q.ESignature, q.Notes)
	}
	var none *trustlist.Set
	if q := none.Qualify(signer, time.Now(), nil); q.Qualified() || none.Anchors(time.Now(), true) != nil {
		t.Error("a nil set:", q.ESignature)
	}
}

func ExampleLoad() {
	// The European Commission publishes the certificates the list of lists is
	// signed with; here a stand-in operator signs both lists.
	t := &testing.T{}
	w := newWorld(t)
	top := w.top(t, "2030-01-01T00:00:00Z")
	national := w.list(t, member(state(w.ca.Certificate, "granted", granted, "")))

	set, err := trustlist.Load(context.Background(), top, func(ctx context.Context, location string) ([]byte, error) {
		return national, nil // fetched from location
	}, &trustlist.Options{Signers: w.signers})
	if err != nil {
		log.Fatal(err)
	}
	for _, list := range set.Lists {
		fmt.Println(list.Territory, list.Signature, list.Used)
	}
	q := set.Qualify(qualified(t, w.ca).Certificate, time.Now(), nil)
	fmt.Println(q.ESignature, q.QSCD)
	// Output:
	// LU valid true
	// qualified true
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">` + scheme("LU", trustlist.TypeNationalList, "", "") +
		member(`<ServiceTypeIdentifier>a</ServiceTypeIdentifier><ServiceStatus>b</ServiceStatus><StatusStartingTime>2020-01-01T00:00:00Z</StatusStartingTime>`) +
		`</TrustServiceStatusList>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		list, err := trustlist.Parse(data, trustlist.Limits{})
		if err != nil {
			return
		}
		for _, p := range list.Providers {
			for _, s := range p.Services {
				s.At(time.Now())
			}
		}
		if _, err := trustlist.Parse(data, trustlist.Limits{}); err != nil {
			t.Fatal("accepted once only")
		}
	})
}

// Whoever handles a signed file can add certificates that take up the search
// for a path. That leaves the question open: it does not answer it.
func TestQualifyLimitReached(t *testing.T) {
	w := newWorld(t)
	fail := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	ca := func(subject string, id []byte, key *ecdsa.PrivateKey, parent *pkix.Identity, years int) *pkix.Certificate {
		name, err := pkix.ParseNameString(subject)
		fail(err)
		public, err := pkix.NewPublicKeyInfo(key.Public())
		fail(err)
		constraints, err := pkix.BasicConstraints{CA: true}.Extension()
		fail(err)
		extensions := pkix.Extensions{constraints}
		if id != nil {
			x, err := pkix.SubjectKeyIDExtension(id)
			fail(err)
			extensions = append(extensions, x)
		}
		template := &pkix.CertificateTemplate{Subject: name, PublicKey: public, Extensions: extensions,
			NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().AddDate(years, 0, 0)}
		var c *pkix.Certificate
		if parent != nil {
			c, err = pkix.CreateCertificate(template, parent.Certificate, parent.PrivateKey, nil)
		} else {
			c, err = pkix.CreateCertificate(template, nil, key, nil)
		}
		fail(err)
		return c
	}
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		fail(err)
		return k
	}
	intermediateKey, junkKey := key(), key()
	intermediate := &pkix.Identity{Certificate: ca("CN=Issuing CA", nil, intermediateKey, w.ca, 2), PrivateKey: intermediateKey}
	signer := qualified(t, intermediate).Certificate
	set, err := w.load(t, w.top(t, "2030-01-01T00:00:00Z"), w.list(t, member(state(w.ca.Certificate, "granted", granted, ""))))
	fail(err)
	if q := set.Qualify(signer, time.Now(), []*pkix.Certificate{intermediate.Certificate}); q.ESignature != trustlist.Qualified {
		t.Fatal("without junk:", q.ESignature, q.Notes)
	}
	// As many namesakes of the issuing CA as are tried, each with its key
	// identifier and a later end, so that they are tried first.
	id, ok := intermediate.Certificate.SubjectKeyID()
	if !ok {
		t.Fatal("no subject key identifier")
	}
	intermediates := []*pkix.Certificate{intermediate.Certificate}
	for i := range 64 {
		intermediates = append(intermediates, ca("CN=Issuing CA", id, junkKey, nil, 3+i))
	}
	q := set.Qualify(signer, time.Now(), intermediates)
	if q.ESignature != trustlist.Indeterminate || q.ESeal != trustlist.Indeterminate || q.Web != trustlist.Indeterminate {
		t.Error(q.ESignature, q.ESeal, q.Web, q.Notes)
	}
}
