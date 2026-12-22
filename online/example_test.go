package online_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"time"

	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/tsp"
)

// recorded answers from memory, so that the examples need no network.
func recorded(exchanges ...online.Exchange) *online.Fetcher {
	return online.New(&online.Options{Replay: &online.Recording{Exchanges: exchanges, IgnoreBody: true}})
}

func answer(method, url string, body []byte) online.Exchange {
	return online.Exchange{Method: method, URL: url, Status: 200, Body: body}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// issue makes a root and a certificate under it that names where its
// revocation data and its issuer are.
func issue() (root, leaf *pkix.Certificate, key ed25519.PrivateKey) {
	_, key, _ = ed25519.GenerateKey(rand.Reader)
	now := time.Now().Add(-time.Hour)
	root = must(pkix.CreateRoot(must(pkix.ParseNameString("CN=Example Root")), key, now, 30, nil))
	location := func(u string) pkix.GeneralName { return pkix.GeneralName{Kind: pkix.URIName, Text: u} }
	aia := must(pkix.AuthorityInfoAccessExtension([]pkix.AccessDescription{
		{Method: []int{1, 3, 6, 1, 5, 5, 7, 48, 2}, Location: location("http://ca.example/root.cer")},
		{Method: []int{1, 3, 6, 1, 5, 5, 7, 48, 1}, Location: location("http://ca.example/ocsp")},
	}))
	points := must(pkix.CRLDistributionPointsExtension([]pkix.DistributionPoint{
		{FullName: []pkix.GeneralName{location("http://ca.example/root.crl")}}}))
	leaf = must(pkix.CreateCertificate(&pkix.CertificateTemplate{
		Subject: must(pkix.ParseNameString("CN=Example Leaf")), PublicKey: root.PublicKey,
		NotBefore: now, NotAfter: now.AddDate(0, 0, 7), Extensions: pkix.Extensions{aia, points},
	}, root, key, nil))
	return root, leaf, key
}

func revocationList(root *pkix.Certificate, key crypto.Signer) []byte {
	now := time.Now().Add(-time.Minute)
	return must(pkix.CreateCRL(&pkix.CRLTemplate{ThisUpdate: now, NextUpdate: now.Add(24 * time.Hour),
		Number: big.NewInt(1)}, root, key, nil)).Raw
}

func ExampleGuard() {
	g := online.Guard{Permit: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}
	for _, a := range []string{"93.184.216.34", "169.254.169.254", "10.1.2.3", "::ffff:127.0.0.1"} {
		fmt.Println(a, g.Blocked(netip.MustParseAddr(a)))
	}
	// Output:
	// 93.184.216.34 false
	// 169.254.169.254 true
	// 10.1.2.3 false
	// ::ffff:127.0.0.1 true
}

func ExampleFetcher_Do() {
	f := online.New(nil)
	// A URL from a certificate or a message cannot reach the program's own
	// network.
	_, err := f.Do(context.Background(), &online.Request{URL: "http://127.0.0.1:8080/admin"})
	var failed *online.Error
	if errors.As(err, &failed) {
		fmt.Println(failed.Reason)
	}
	// Output: address-blocked
}

func ExampleRecording() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "hello")
	}))
	defer server.Close()
	ctx := context.Background()
	request := &online.Request{URL: server.URL, Trusted: true}

	log := &online.Recording{}
	must(online.New(&online.Options{Record: log}).Do(ctx, request))
	written := must(log.MarshalJSON())
	server.Close()

	replay := must(online.ParseRecording(written))
	res := must(online.New(&online.Options{Replay: replay}).Do(ctx, request))
	fmt.Printf("%s\n", res.Body)
	// Output: hello
}

func ExampleAIA() {
	root, leaf, _ := issue()
	client := &online.AIA{Fetcher: recorded(answer("GET", "http://ca.example/root.cer", root.Raw))}
	for _, got := range must(client.FetchIssuers(context.Background(), leaf)) {
		fmt.Println(got.URL, len(got.Certificates), got.Err)
	}
	// Output: http://ca.example/root.cer 1 <nil>
}

func ExampleCRL() {
	root, leaf, key := issue()
	client := &online.CRL{Fetcher: recorded(answer("GET", "http://ca.example/root.crl", revocationList(root, key)))}
	for _, got := range must(client.FetchFor(context.Background(), leaf)) {
		fmt.Println(got.URL, got.Currency, got.Err)
	}
	// Output: http://ca.example/root.crl current <nil>
}

func ExampleOCSP() {
	root, leaf, key := issue()
	now := time.Now().Add(-time.Minute)
	response := must(ocsp.CreateResponse(&ocsp.ResponseTemplate{Issuer: root, ProducedAt: now,
		Responses: []ocsp.SingleResponse{{Certificate: leaf, CertificateStatus: ocsp.CertificateStatus{
			Status: pkix.OCSPGood, ThisUpdate: now, NextUpdate: now.Add(time.Hour)}}}}, key, nil))
	client := &online.OCSP{Fetcher: recorded(answer("POST", "http://ca.example/ocsp", response)), Post: true}
	got := must(client.Query(context.Background(), leaf, root))
	// The answer is only to be believed once its signature has been checked.
	checked, err := ocsp.Verify(got.Raw, leaf, root, nil)
	fmt.Println(got.Claimed.Status, checked.Status, err)
	// Output: good good <nil>
}

func ExampleSource() {
	root, leaf, key := issue()
	source := &online.Source{Preference: online.CRLThenOCSP,
		Fetcher: recorded(answer("GET", "http://ca.example/root.crl", revocationList(root, key)))}
	report, err := validate.ValidateContext(context.Background(), leaf,
		&validate.Options{Anchors: validate.Anchors(root), Revocation: validate.RequireAll}, source)
	fmt.Println(report.Verdict, report.Revocation, err)
	// Output: valid good <nil>
}

func ExampleTSA() {
	authority := &online.TSA{URL: "http://tsa.example/",
		Fetcher: recorded(answer("POST", "http://tsa.example/", []byte{0x30, 0}))}
	client := &tsp.Client{Send: authority.Send}
	_, err := client.Timestamp(context.Background(), crypto.SHA256, make([]byte, 32))
	fmt.Println(err != nil)
	// Output: true
}

func ExampleWKD() {
	address := "joe.doe@example.org"
	advanced, _, err := openpgp.WKDURLs(address)
	if err != nil {
		panic(err)
	}
	client := &online.WKD{Fetcher: recorded(answer("GET", advanced, []byte("certificate octets")))}
	got := must(client.Lookup(context.Background(), address))
	// got.Key.Certificates reads the certificates that are for the address.
	fmt.Printf("%s %s\n", got.Tried, got.Key.Data)
	// Output: [advanced] certificate octets
}

func ExampleHKP() {
	index := "info:1:1\npub:0123456789ABCDEF0123456789ABCDEF01234567:1:4096:1700000000::\n" +
		"uid:Alice%20%3Calice%40example.org%3E:1700000000::\n"
	client := &online.HKP{Server: "hkps://keys.example", Fetcher: recorded(answer("GET",
		"https://keys.example/pks/lookup?fingerprint=on&op=index&options=mr&search=alice", []byte(index)))}
	for _, k := range must(client.Index(context.Background(), "alice")) {
		fmt.Println(k.KeyID, k.UserIDs)
	}
	// Output: 0123456789ABCDEF0123456789ABCDEF01234567 [Alice <alice@example.org>]
}

func ExampleVKS() {
	client := &online.VKS{Fetcher: recorded(answer("GET",
		"https://keys.openpgp.org/vks/v1/by-keyid/0123456789ABCDEF", []byte("certificate octets")))}
	key := must(client.ByKeyID(context.Background(), "0123456789abcdef"))
	fmt.Printf("%s\n", key.Data)
	_, err := client.ByKeyID(context.Background(), "../../upload")
	fmt.Println(errors.Is(err, online.ErrInvalidQuery))
	// Output:
	// certificate octets
	// true
}

func ExampleTLSProbe() {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	at := netip.MustParseAddrPort(server.Listener.Addr().String())
	report := must((&online.TLSProbe{}).Probe(context.Background(), at.Addr().String(), int(at.Port())))
	fmt.Println(report.Groups["X25519MLKEM768"], report.HybridPQ, len(report.Certificates) > 0, report.Trusted)
	// Output: supported true true false
}
