package pkcs8_test

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"recursiveai.org/go/onecrypto/policy"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/slhdsa"
)

// reread writes a key and reads it back.
func reread(t *testing.T, data []byte, form pkcs8.Form) {
	t.Helper()
	k, err := pkcs8.ParsePrivateKey(data, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := pkcs8.MarshalForm(k, form)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, data) {
		t.Fatal("written differently")
	}
}

// The examples of RFC 9881 and RFC 9935, appendix C.
func TestMLKeyForms(t *testing.T) {
	for _, family := range []string{"mldsa", "mlkem"} {
		reread(t, read(t, family+"-seed.der"), pkcs8.FormSeed)
		reread(t, read(t, family+"-seed.der"), pkcs8.FormDefault)
		reread(t, read(t, family+"-expanded.der"), pkcs8.FormExpanded)
		reread(t, read(t, family+"-expanded.der"), pkcs8.FormDefault)
		reread(t, read(t, family+"-both.der"), pkcs8.FormBoth)

		k, err := pkcs8.ParsePrivateKey(read(t, family+"-expanded.der"), policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		for _, form := range []pkcs8.Form{pkcs8.FormSeed, pkcs8.FormBoth, 99} {
			if _, err := pkcs8.MarshalForm(k, form); !errors.Is(err, onecrypto.ErrUnsupported) {
				t.Errorf("%s form %d without a seed: %v", family, form, err)
			}
		}
		info, err := pkcs8.Parse(read(t, family+"-seed.der"), policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		info.Algorithm.Parameters = []byte{5, 0}
		if _, err := info.Key(); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s with NULL parameters: %v", family, err)
		}
	}
	for _, name := range []string{"mldsa-inconsistent-1", "mldsa-inconsistent-2", "mldsa-inconsistent-3",
		"mlkem-inconsistent-1", "mlkem-inconsistent-3"} {
		if _, err := pkcs8.ParsePrivateKey(read(t, name+".der"), policy.Limits{}); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSLHDSA(t *testing.T) {
	key, err := slhdsa.GenerateKey(nil, slhdsa.SHA2_128f)
	if err != nil {
		t.Fatal(err)
	}
	data, err := pkcs8.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	reread(t, data, pkcs8.FormDefault)
	if _, err := pkcs8.MarshalForm(key, pkcs8.FormSeed); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Error(err)
	}
}

// The private keys of the composite drafts' test vectors.
func TestComposite(t *testing.T) {
	b, err := os.ReadFile("../pkix/testdata/composite.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]struct{ PKCS8 string }
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	n := 0
	for name, x := range v {
		if x.PKCS8 == "" {
			continue
		}
		n++
		data, err := hex.DecodeString(x.PKCS8)
		if err != nil {
			t.Fatal(err)
		}
		reread(t, data, pkcs8.FormDefault)
		k, err := pkcs8.ParsePrivateKey(data, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		var public crypto.PublicKey
		switch k := k.(type) {
		case *composite.PrivateKey:
			public = k.Public()
		case *composite.DecapsulationKey:
			public = k.Public()
		default:
			t.Fatalf("%s: %T", name, k)
		}
		spki, err := pkcs8.MarshalPublicKey(public)
		if err != nil {
			t.Fatal(err)
		}
		again, err := pkcs8.ParsePublicKey(spki)
		if err != nil || !again.(interface{ Equal(crypto.PublicKey) bool }).Equal(public) {
			t.Fatalf("%s: public key: %v", name, err)
		}
	}
	if n != 30 {
		t.Fatal(n, "keys")
	}
}

// A stateful private key is not loaded: nothing here records the signatures
// it has made.
func TestStatefulKeysAreNotLoaded(t *testing.T) {
	for _, oid := range []string{
		"060b2a864886f70d0109100311", // id-alg-hss-lms-hashsig
		"06082b06010505070622",       // id-alg-xmss-hashsig
		"06082b06010505070623",       // id-alg-xmssmt-hashsig
	} {
		alg, _ := hex.DecodeString(oid)
		body := append([]byte{2, 1, 0, 0x30, byte(len(alg))}, alg...)
		body = append(body, 4, 4, 1, 2, 3, 4)
		data := append([]byte{0x30, byte(len(body))}, body...)
		if k, err := pkcs8.ParsePrivateKey(data, policy.Limits{}); k != nil || !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Errorf("%s: %v, %v", oid, k, err)
		}
	}
}

func ExampleMarshalForm() {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		fmt.Println(err)
		return
	}
	// The seed is the short form; Marshal writes it too.
	data, err := pkcs8.MarshalForm(key, pkcs8.FormSeed)
	if err != nil {
		fmt.Println(err)
		return
	}
	read, err := pkcs8.ParsePrivateKey(data, policy.Limits{})
	fmt.Printf("%T %d %v\n", read, len(data), err)
	// Output: *mldsa.PrivateKey 54 <nil>
}
