package online

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"recursiveai.org/go/onecrypto"
)

func TestGuard(t *testing.T) {
	var g Guard
	for _, a := range []string{"0.0.0.0", "10.1.2.3", "100.100.100.200", "127.0.0.1", "169.254.169.254", "168.63.129.16",
		"172.31.0.1", "192.168.1.1", "224.0.0.1", "255.255.255.255", "::", "::1", "::ffff:127.0.0.1", "::ffff:a9fe:a9fe",
		"::127.0.0.1", "::ffff:0:127.0.0.1", "64:ff9b::7f00:1", "64:ff9b:1::1", "2002:7f00:1::1", "2001::1", "2001:db8::1",
		"fc00::1", "fd00:ec2::254", "fe80::1", "fe80::1%eth0", "2606:4700::1%eth0", "ff02::1", "100::1", "3fff::1",
		"5f00::1"} {
		if !g.Blocked(netip.MustParseAddr(a)) {
			t.Errorf("%s passed", a)
		}
	}
	for _, a := range []string{"1.1.1.1", "8.8.8.8", "100.128.0.0", "::ffff:8.8.8.8", "64:ff9b::808:808",
		"2002:808:808::1", "2606:4700:4700::1111"} {
		if g.Blocked(netip.MustParseAddr(a)) {
			t.Errorf("%s refused", a)
		}
	}
	if !g.Blocked(netip.Addr{}) {
		t.Error("the invalid address passed")
	}
}

type resolverFunc func(host string) []netip.Addr

func (f resolverFunc) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a := f(host); a != nil {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

// refused fails the test unless the fetch ends with the reason.
func refused(t *testing.T, f *Fetcher, r *Request, want Reason) {
	t.Helper()
	_, err := f.Do(context.Background(), r)
	var fe *Error
	if !errors.As(err, &fe) || fe.Reason != want {
		t.Errorf("%s: got %v, want %s", r.URL, err, want)
	}
}

func TestBypass(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if to := r.URL.Query().Get("to"); to != "" {
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
		}
	}))
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())

	var lookups atomic.Int32
	var dialled atomic.Int32
	f := New(&Options{
		Resolver: resolverFunc(func(host string) []netip.Addr {
			switch host {
			case "inside.test":
				return addrs("127.0.0.1")
			case "mixed.test":
				return addrs("93.184.216.34", "10.0.0.1")
			case "mapped.test":
				return addrs("::ffff:127.0.0.1")
			case "rebind.test":
				// Public when first asked, internal afterwards.
				if lookups.Add(1) == 1 {
					return addrs("93.184.216.34")
				}
				return addrs("127.0.0.1")
			}
			return nil
		}),
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialled.Add(1)
			return nil, errors.New("not dialled in a test")
		},
	})
	for _, host := range []string{"inside.test", "mixed.test", "mapped.test", "127.0.0.1", "[::1]", "[::ffff:127.0.0.1]",
		"[::ffff:7f00:1]", "[0:0:0:0:0:0:0:1]", "[::1%25lo]", "169.254.169.254"} {
		refused(t, f, &Request{URL: "http://" + host + ":" + port + "/"}, AddressBlocked)
	}
	if dialled.Load() != 0 {
		t.Fatal("a refused address was dialled")
	}
	// The address dialled is the one checked: the first answer is used once.
	refused(t, f, &Request{URL: "http://rebind.test/"}, NetworkError)
	refused(t, f, &Request{URL: "http://rebind.test/"}, AddressBlocked)
	if dialled.Load() != 1 || lookups.Load() != 2 {
		t.Errorf("%d dials, %d lookups", dialled.Load(), lookups.Load())
	}

	refused(t, f, &Request{URL: "http://user:secret@example.test/"}, UserInfoNotAllowed)
	refused(t, f, &Request{URL: "http://@example.test/", Trusted: true}, UserInfoNotAllowed)
	refused(t, f, &Request{URL: "file:///etc/passwd", Trusted: true}, SchemeNotAllowed)
	refused(t, f, &Request{URL: "http://127。0.0.1/"}, InvalidURL)
	refused(t, f, &Request{URL: "http:///x"}, InvalidURL)
	for _, host := range []string{"2130706433", "127.1", "0x7f000001", "0177.0.0.1", "127.0.0.01"} {
		refused(t, f, &Request{URL: "http://" + host + "/", Trusted: true}, InvalidURL)
	}
	refused(t, f, &Request{URL: "http://127.0.0.1./"}, AddressBlocked)
	_, err := f.Do(context.Background(), &Request{URL: "http://u:hunter2@[bad/"})
	if err == nil || errors.Is(err, onecrypto.ErrPolicy) || !errors.Is(err, onecrypto.ErrFormat) ||
		containsSecret(err.Error()) {
		t.Errorf("unparsable URL: %v", err)
	}

	// Redirects are untrusted even after a trusted first URL, and a trusted
	// connection kept alive is not used for them.
	open := New(nil)
	before := hits.Load()
	refused(t, open, &Request{URL: server.URL + "/?to=" + server.URL, Trusted: true}, AddressBlocked)
	refused(t, open, &Request{URL: server.URL}, AddressBlocked)
	if hits.Load() != before+1 {
		t.Errorf("the server was reached %d times", hits.Load()-before)
	}
	permitted := New(&Options{Guard: Guard{Permit: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}})
	refused(t, permitted, &Request{URL: server.URL + "/?to=http://[::1]:" + port + "/"}, AddressBlocked)
	refused(t, permitted, &Request{URL: server.URL + "/?to=http://u@127.0.0.1/"}, UserInfoNotAllowed)

	// A dialer that goes elsewhere than asked is caught.
	astray := New(&Options{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}})
	refused(t, astray, &Request{URL: "http://93.184.216.34/"}, AddressBlocked)

	// A transport that connects by itself cannot be held to the guard.
	opaque := New(&Options{Transport: roundTripper(http.DefaultTransport.RoundTrip)})
	refused(t, opaque, &Request{URL: "http://example.test/"}, AddressBlocked)

	// A caller's *http.Transport loses its proxy and its own dialers.
	proxied := New(&Options{Transport: &http.Transport{
		Proxy:          http.ProxyFromEnvironment,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) { panic("unguarded dial") },
	}})
	refused(t, proxied, &Request{URL: "https://127.0.0.1:" + port + "/"}, AddressBlocked)
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func containsSecret(s string) bool {
	for i := 0; i+7 <= len(s); i++ {
		if s[i:i+7] == "hunter2" {
			return true
		}
	}
	return false
}

func TestPublicOnly(t *testing.T) {
	// A secret key packet under a public key label.
	binary := []byte{0xc5, 0x01, 0x04}
	for _, s := range []string{string(binary), "-----BEGIN PGP PRIVATE KEY BLOCK-----",
		"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxQEE\n-----END PGP PUBLIC KEY BLOCK-----\n",
		"-----BEGIN PGP PUBLIC KEY BLOCK-----\nnot armor"} {
		if err := publicOnly(s); !errors.Is(err, ErrSecretKey) {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func FuzzParseRecording(f *testing.F) {
	f.Add([]byte(`{"exchanges":[{"method":"GET","url":"http://a/","status":200,"body":"eA=="}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ParseRecording(data)
		if err != nil {
			return
		}
		out, err := r.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseRecording(out); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzParseHKPIndex(f *testing.F) {
	f.Add([]byte("info:1:1\npub:ABCD:1:2048:1:2:r\nuid:a%40b:1::\n"))
	f.Fuzz(func(_ *testing.T, data []byte) { parseHKPIndex(data) })
}

func FuzzParseFetched(f *testing.F) {
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"))
	f.Add([]byte{0x30, 0x80, 0, 0})
	f.Fuzz(func(_ *testing.T, data []byte) {
		parseCertificates(data)
		parseCRL(data)
		parseWKDPolicy(data)
	})
}

func FuzzReadServerHello(f *testing.F) {
	hello := clientHello("a.test", []uint16{groupX25519}, make([]byte, 32))
	f.Add(hello)
	f.Add([]byte{21, 3, 3, 0, 2, 2, 40})
	f.Fuzz(func(_ *testing.T, data []byte) {
		readServerHello(&sliceReader{data})
		selectedGroup(data)
	})
}

type sliceReader struct{ b []byte }

func (r *sliceReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, net.ErrClosed
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

func FuzzURLs(f *testing.F) {
	f.Add("hkp://keys.example.org")
	f.Add("http://[::1%25lo]:80/")
	fetcher := New(nil)
	f.Fuzz(func(_ *testing.T, s string) {
		serverURL(s)
		fetcher.checkURL(s, true, false)
	})
}

func TestPublicOnlyAfterByteOrderMark(t *testing.T) {
	s := "\ufeff-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxQEE\n-----END PGP PUBLIC KEY BLOCK-----\n"
	if err := publicOnly(s); !errors.Is(err, ErrSecretKey) {
		t.Error(err)
	}
}
