package stdpolicy_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	stdpkix "crypto/x509/pkix"
	"math/big"
	"reflect"
	"sync"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/internal/stdpolicy"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/pkix/validate"
	"recursiveai.org/go/onecrypto/policy"
)

func TestGet(t *testing.T) {
	shared := stdpolicy.Get()
	if shared != stdpolicy.Get() {
		t.Fatal("not one copy")
	}
	for name, preset := range map[string]func() *policy.Policy{
		"Standard": policy.Standard, "Strict": policy.Strict, "CNSA2": policy.CNSA2,
		"Permissive": policy.Permissive, "nil Clone": (*policy.Policy)(nil).Clone,
	} {
		p := preset()
		if p == shared || reflect.ValueOf(p.Rules).Pointer() == reflect.ValueOf(shared.Rules).Pointer() {
			t.Errorf("%s hands out the shared copy", name)
		}
	}
	if !reflect.DeepEqual(shared, policy.Standard()) {
		t.Error("the shared copy is not Standard")
	}
}

// reach fails when the shared policy can be got at through the exported fields
// of v, or of what an error in them wraps.
func reach(t *testing.T, path string, v reflect.Value, seen map[uintptr]bool) {
	t.Helper()
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() || seen[v.Pointer()] {
			return
		}
		if v.Pointer() == reflect.ValueOf(stdpolicy.Get()).Pointer() {
			t.Errorf("%s is the shared policy", path)
			return
		}
		seen[v.Pointer()] = true
		reach(t, path, v.Elem(), seen)
	case reflect.Interface:
		if !v.IsNil() {
			reach(t, path, v.Elem(), seen)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Type().Field(i); f.IsExported() {
				reach(t, path+"."+f.Name, v.Field(i), seen)
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() != reflect.Uint8 {
			for i := range v.Len() {
				reach(t, path+"[]", v.Index(i), seen)
			}
		}
	case reflect.Map:
		for i := v.MapRange(); i.Next(); {
			reach(t, path+"[]", i.Value(), seen)
		}
	}
}

// TestCallersCannotReach uses the library without a policy while other
// goroutines change the policies the presets return. Under the race detector it
// also shows that they share nothing with what the library reads.
func TestCallersCannotReach(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: stdpkix.Name{CommonName: "root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := pkix.ParseCertificate(der, nil)
	if err != nil {
		t.Fatal(err)
	}
	pgp, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"a@example.org"}})
	if err != nil {
		t.Fatal(err)
	}

	use := func() {
		returned := func(name string, values ...any) {
			for _, v := range values {
				reach(t, name, reflect.ValueOf(v), map[uintptr]bool{})
			}
		}

		path := &validate.Options{Anchors: validate.Anchors(parsed), Revocation: validate.RequireNone}
		report, err := validate.Validate(parsed, path)
		if err != nil || report.Err() != nil {
			t.Error("validate:", err)
		}
		returned("validate", report, path)

		signing := &cms.SignOptions{}
		message, err := cms.SignBytes([]byte("text"), []cms.Signer{{Certificate: certificate, Key: key}}, signing)
		if err != nil {
			t.Error("cms sign:", err)
		}
		verifying := &cms.VerifyOptions{Roots: []*x509.Certificate{certificate}, Revocation: validate.RequireNone}
		_, verified, err := cms.VerifyBytes(message, verifying)
		if err != nil {
			t.Error("cms verify:", err)
		}
		_, refused, err := cms.VerifyBytes(message, nil)
		if err == nil {
			t.Error("cms verify without roots passed")
		}
		returned("cms", verified, refused, err, signing, verifying)

		ring := openpgp.Keyring{pgp}
		sign := &openpgp.SignOptions{}
		signed, err := openpgp.SignBytes([]byte("text"), []openpgp.Signer{{Certificate: pgp}}, sign)
		if err != nil {
			t.Error("openpgp sign:", err)
		}
		verify := &openpgp.VerifyOptions{Signers: ring}
		_, result, err := openpgp.VerifyBytes(signed, verify)
		if err != nil {
			t.Error("openpgp verify:", err)
		}
		encrypt := &openpgp.EncryptOptions{}
		encrypted, err := openpgp.EncryptBytes([]byte("text"), ring, encrypt)
		if err != nil {
			t.Error("openpgp encrypt:", err)
		}
		decrypt := &openpgp.DecryptOptions{}
		_, opened, err := openpgp.DecryptBytes(encrypted, ring, decrypt)
		if err != nil {
			t.Error("openpgp decrypt:", err)
		}
		returned("openpgp", result, opened, sign, verify, encrypt, decrypt)
		if path.Policy != nil || signing.Policy != nil || verifying.Policy != nil ||
			sign.Policy != nil || verify.Policy != nil || encrypt.Policy != nil || decrypt.Policy != nil {
			t.Error("a default was written into the caller's options")
		}
	}

	var wait sync.WaitGroup
	for range 4 {
		wait.Add(2)
		go func() {
			defer wait.Done()
			use()
		}()
		go func() {
			defer wait.Done()
			for _, p := range []*policy.Policy{policy.Standard(), policy.Strict(), policy.CNSA2()} {
				clear(p.Rules)
				p.MinRSABits, p.Limits.MaxSigners = 1<<20, 1
			}
		}()
	}
	wait.Wait()
	if !reflect.DeepEqual(stdpolicy.Get(), policy.Standard()) {
		t.Error("the shared copy was changed")
	}
}
