package openpgp_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
)

func alice(t testing.TB) *openpgp.Certificate {
	c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"Alice <alice@example.org>"}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func field(t testing.TB, c *openpgp.Certificate) string {
	h, err := openpgp.AutocryptHeader{Address: "alice@example.org", Certificate: c, PreferEncrypt: true}.Format(c.Primary.Created())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimPrefix(h, "Autocrypt: ")
}

func TestAutocryptRoundTrip(t *testing.T) {
	c := alice(t)
	address, key, mutual, err := openpgp.ParseAutocryptHeader(field(t, c))
	if err != nil || address != "alice@example.org" || !mutual || key.HasSecret() || len(key.Subkeys) != 1 {
		t.Fatal(address, mutual, err)
	}
	message, code, err := c.NewSetupMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	back, _, err := openpgp.OpenSetupMessage(message, code)
	if err != nil || !back.HasSecret() || !bytes.Equal(back.Fingerprint(), c.Fingerprint()) {
		t.Fatal(err)
	}
	wrong := []byte(code)
	wrong[0] = '0' + (wrong[0]-'0'+1)%10
	if _, _, err := openpgp.OpenSetupMessage(message, string(wrong)); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Errorf("wrong code: %v", err)
	}
}

func TestLookupRefusesSecretsAndForeignDomains(t *testing.T) {
	armored, err := alice(t).ArmoredSecret()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openpgp.ReadLookupResponse(armored, nil); err == nil {
		t.Error("a response with a secret key was read")
	}
	for _, address := range []string{"a@evil.example/x", "a@b?c", "a@b#c", "a@b:1", "a@", "@b", "a@b..c", "a@ b", "a\n@b"} {
		if _, _, err := openpgp.WKDURLs(address); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%q: %v", address, err)
		}
	}
}

func FuzzParseAutocryptHeader(f *testing.F) {
	f.Add(field(f, alice(f)))
	f.Add("addr=a@b; keydata=AAAA")
	f.Fuzz(func(t *testing.T, value string) {
		if _, c, _, err := openpgp.ParseAutocryptHeader(value); err == nil && (c == nil || c.HasSecret()) {
			t.Fatal("accepted without a public certificate")
		}
	})
}

func FuzzReadLookupResponse(f *testing.F) {
	f.Add(load("a3-v6-cert.asc"), "alice@example.org")
	f.Fuzz(func(t *testing.T, response []byte, address string) {
		ring, err := openpgp.ReadLookupResponse(response, &openpgp.LookupOptions{Address: address})
		if err != nil {
			return
		}
		for _, c := range ring {
			if c.HasSecret() {
				t.Fatal("secret key kept")
			}
		}
	})
}

func FuzzOpenSetupMessage(f *testing.F) {
	message, code, err := alice(f).NewSetupMessage(&openpgp.SetupOptions{Code: strings.Repeat("1", 36)})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(message)
	f.Fuzz(func(t *testing.T, data []byte) {
		if c, _, err := openpgp.OpenSetupMessage(data, code); err == nil && !c.HasSecret() {
			t.Fatal("no secret key")
		}
	})
}
