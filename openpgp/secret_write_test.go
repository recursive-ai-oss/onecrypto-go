package openpgp_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// Only the calls with "Secret" in their name write secret key data.
func TestSecretKeyIsWrittenOnlyByName(t *testing.T) {
	for _, version := range []int{4, 6} {
		c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"a@example.org"}, Version: version})
		if err != nil {
			t.Fatal(err)
		}
		var secrets [][]byte
		for _, k := range c.Keys() {
			secrets = append(secrets, k.Secret.Data)
		}
		// leaks reports whether b holds any of the secret key data, in binary,
		// in armor or as base64 text.
		leaks := func(b []byte) bool {
			if a, err := packet.DecodeArmor(b, nil); err == nil {
				b = a.Data
			}
			for _, s := range secrets {
				if bytes.Contains(b, s) || bytes.Contains(b, []byte(base64.StdEncoding.EncodeToString(s))) ||
					bytes.Contains(b, []byte(fmt.Sprint(s))) || bytes.Contains(b, []byte(fmt.Sprintf("%#v", s)[len("[]byte{"):])) {
					return true
				}
			}
			return false
		}
		written := func(write func(*bytes.Buffer) error) []byte {
			var b bytes.Buffer
			if err := write(&b); err != nil {
				t.Fatal(err)
			}
			return b.Bytes()
		}
		armored, err := c.Armored()
		if err != nil {
			t.Fatal(err)
		}
		marshalled, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		for name, out := range map[string][]byte{
			"WriteTo":          written(func(b *bytes.Buffer) error { _, err := c.WriteTo(b); return err }),
			"WriteWithLocalTo": written(func(b *bytes.Buffer) error { _, err := c.WriteWithLocalTo(b); return err }),
			"Armored":          armored,
			"JSON":             marshalled,
			"format":           fmt.Appendf(nil, "%v %+v %#v %v %+v %#v", c, c.Primary, c.Primary.Secret, *c.Primary.Secret, *c.Primary.Secret, *c.Primary.Secret),
		} {
			if leaks(out) {
				t.Errorf("v%d: %s shows secret key data", version, name)
			}
		}
		for _, out := range [][]byte{armored, written(func(b *bytes.Buffer) error { _, err := c.WriteTo(b); return err })} {
			ring, err := openpgp.ParseCertificates(out, policy.Limits{})
			if err != nil || ring[0].HasSecret() || len(ring[0].Subkeys) != len(c.Subkeys) {
				t.Errorf("v%d: public form: %v", version, err)
			}
		}
		secretArmor, err := c.ArmoredSecret()
		if err != nil {
			t.Fatal(err)
		}
		for _, out := range [][]byte{secretArmor, written(func(b *bytes.Buffer) error { _, err := c.WriteSecretTo(b); return err })} {
			ring, err := openpgp.ParseCertificates(out, policy.Limits{})
			if err != nil || !ring[0].HasSecret() || !leaks(out) {
				t.Errorf("v%d: secret form: %v", version, err)
			}
		}
	}
}
