package sshkey_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/sshkey"
)

// webAuthnKey is a security key used through a browser (PROTOCOL.u2f).
type webAuthnKey struct {
	priv *ecdsa.PrivateKey
	pub  *sshkey.PublicKey
}

func newWebAuthnKey(t *testing.T) webAuthnKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := priv.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	blob := sshkey.AppendString(sshkey.AppendString(nil, sshkey.KeyTypeSKECDSA), "nistp256")
	pub, err := sshkey.ParsePublicKey(sshkey.AppendString(sshkey.AppendString(blob, point.Bytes()), "example.org"))
	if err != nil {
		t.Fatal(err)
	}
	return webAuthnKey{priv, pub}
}

// sign signs data as an authenticator would; rest ends the client data.
func (k webAuthnKey) sign(t *testing.T, data []byte, flags byte, rest string) []byte {
	t.Helper()
	const origin = "https://example.org"
	client := `{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(data) +
		`","origin":"` + origin + `"` + rest + "}"
	app, hash := sha256.Sum256([]byte("example.org")), sha256.Sum256([]byte(client))
	signed := append(append(app[:], flags, 0, 0, 0, 3), hash[:]...)
	digest := sha256.Sum256(signed)
	der, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &v); err != nil {
		t.Fatal(err)
	}
	sig := sshkey.AppendString(nil, sshkey.SignatureWebAuthn)
	sig = sshkey.AppendString(sig, sshkey.AppendMpint(sshkey.AppendMpint(nil, v.R.Bytes()), v.S.Bytes()))
	sig = append(sig, flags, 0, 0, 0, 3)
	return sshkey.AppendString(sshkey.AppendString(sshkey.AppendString(sig, origin), client), "")
}

func TestWebAuthnFlagsAndCrossOrigin(t *testing.T) {
	k := newWebAuthnKey(t)
	verify := func(flags byte, rest string) (*sshkey.SignatureResult, error) {
		return k.pub.VerifySignature([]byte("data"), k.sign(t, []byte("data"), flags, rest),
			sshkey.SignatureAlgorithms(), nil, time.Time{})
	}
	// ssh-keygen calls attested credential data in an assertion invalid.
	if _, err := verify(0x41, ""); !errors.Is(err, errs.ErrFormat) {
		t.Error("attested data flag:", err)
	}
	for rest, want := range map[string]bool{"": false, `,"crossOrigin":false`: false, `,"crossOrigin":true`: true} {
		if res, err := verify(0x05, rest); err != nil || res.CrossOrigin != want {
			t.Errorf("%q: %v", rest, err)
		}
	}
	if _, err := verify(0x05, `,"crossOrigin":"true"`); !errors.Is(err, errs.ErrTampered) {
		t.Error("crossOrigin that is not a boolean:", err)
	}
}

func TestWebAuthnSignedCertificateFromALine(t *testing.T) {
	k := newWebAuthnKey(t)
	_, ed, _ := ed25519.GenerateKey(nil)
	subject, _ := sshkey.NewPublicKey(ed.Public())
	make := func(keyID string) []byte {
		c, err := sshkey.IssueCertificate(subject, ed, &sshkey.CertificateTemplate{
			CertType: sshkey.UserCertificate, KeyID: "alice", Principals: []string{"alice"}, NeverExpires: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		// Put the security key in the place of the authority and sign again.
		signature := sshkey.AppendString(sshkey.AppendString(nil, c.SignatureAlgorithm), c.Signature)
		body := c.Blob[:len(c.Blob)-4-len(signature)-4-len(c.SignatureKey.Blob)]
		body = bytes.Replace(body, []byte("alice"), []byte(keyID), 1)
		body = sshkey.AppendString(body, k.pub.Blob)
		return sshkey.AppendString(body, k.sign(t, body, 0x05, ""))
	}
	line := func(blob []byte) []byte {
		c := &sshkey.Certificate{Type: "ssh-ed25519-cert-v01@openssh.com", Blob: blob}
		return c.MarshalAuthorizedKey()
	}

	blob := make("alice")
	c, err := sshkey.ParseAuthorizedCertificate(line(blob))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.VerifySignature(); err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{blob, line(blob)} {
		loaded, err := onecrypto.Load(data, nil)
		if err != nil || len(loaded.SSHCertificates) != 1 {
			t.Fatal(err)
		}
	}
	// As strict as ParseStrictCertificate.
	if _, err := sshkey.ParseAuthorizedCertificate(line(make("al\x00ce"))); !errors.Is(err, errs.ErrFormat) {
		t.Error("NUL in the key id:", err)
	}
}
