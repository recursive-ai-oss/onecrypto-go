package sshkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"os"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

func read(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type webAuthnCase struct {
	key             *PublicKey
	data, signature []byte
	flags           byte
}

// webAuthnCases puts the published assertions in the SSH wire form of
// PROTOCOL.u2f.
func webAuthnCases(t testing.TB) map[string]webAuthnCase {
	var f struct {
		RPID, Origin string
		Vectors      map[string]struct{ X, Y, Challenge, AuthenticatorData, ClientDataJSON, Signature string }
	}
	if err := json.Unmarshal(read(t, "webauthn.json"), &f); err != nil {
		t.Fatal(err)
	}
	out := map[string]webAuthnCase{}
	for name, v := range f.Vectors {
		blob := AppendString(AppendString(nil, KeyTypeSKECDSA), "nistp256")
		blob = AppendString(blob, append(append([]byte{4}, unhex(t, v.X)...), unhex(t, v.Y)...))
		key, err := ParsePublicKey(AppendString(blob, f.RPID))
		if err != nil {
			t.Fatal(err)
		}
		var rs struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(unhex(t, v.Signature), &rs); err != nil {
			t.Fatal(err)
		}
		auth := unhex(t, v.AuthenticatorData)
		sig := AppendString(nil, SignatureWebAuthn)
		sig = AppendString(sig, AppendMpint(AppendMpint(nil, rs.R.Bytes()), rs.S.Bytes()))
		sig = append(sig, auth[32:37]...)
		sig = AppendString(AppendString(AppendString(sig, f.Origin), unhex(t, v.ClientDataJSON)), auth[37:])
		out[name] = webAuthnCase{key, unhex(t, v.Challenge), sig, auth[32]}
	}
	return out
}

func TestWebAuthnVectors(t *testing.T) {
	for name, c := range webAuthnCases(t) {
		res, err := c.key.VerifySignature(c.data, c.signature, []string{SignatureWebAuthn}, nil, time.Time{})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !res.SecurityKey || res.UserPresent != (c.flags&1 != 0) || res.UserVerified != (c.flags&4 != 0) || res.Origin != "https://example.org" {
			t.Errorf("%s: %+v", name, res)
		}
		// Every bit of the signature and of the data matters.
		for i := range c.signature {
			bad := bytes.Clone(c.signature)
			bad[i] ^= 1
			if _, err := c.key.VerifySignature(c.data, bad, SignatureAlgorithms(), nil, time.Time{}); err == nil {
				t.Fatalf("%s: accepted with byte %d altered", name, i)
			}
		}
		for i := range c.signature {
			if _, err := c.key.VerifySignature(c.data, c.signature[:i], SignatureAlgorithms(), nil, time.Time{}); err == nil {
				t.Fatalf("%s: accepted cut to %d", name, i)
			}
		}
		if _, err := c.key.VerifySignature(append(c.data, 0), c.signature, SignatureAlgorithms(), nil, time.Time{}); !errors.Is(err, errs.ErrTampered) {
			t.Errorf("%s: other data: %v", name, err)
		}
		if _, err := c.key.VerifySignature(c.data, c.signature, []string{KeyTypeSKECDSA}, nil, time.Time{}); !errors.Is(err, errs.ErrPolicy) {
			t.Errorf("%s: not named: %v", name, err)
		}
		if _, err := c.key.VerifySignature(c.data, c.signature, nil, nil, time.Time{}); !errors.Is(err, errs.ErrPolicy) {
			t.Errorf("%s: nothing named: %v", name, err)
		}
	}
}

func TestClientData(t *testing.T) {
	const start = `{"type":"webauthn.get","challenge":"YWJj","origin":"https://a.example"`
	for data, ok := range map[string]bool{
		start + `}`:                                  true,
		start + `,"crossOrigin":false}`:              true,
		start + `,"x":{"type":1,"a":[1,2]}}`:         true,
		start + `x}`:                                 false,
		start + `,"type":"webauthn.create"}`:         false,
		start + `,"challenge":"eHl6"}`:               false,
		start + `,"a":1,"a":2}`:                      false,
		start + `}{}`:                                false,
		start:                                        false,
		`{"challenge":"YWJj","type":"webauthn.get"}`: false,
	} {
		if _, err := checkClientData([]byte(data), []byte("abc"), "https://a.example"); (err == nil) != ok {
			t.Errorf("%s: %v", data, err)
		}
	}
}

// securityKeySignature signs as an authenticator does (PROTOCOL.u2f).
func securityKeySignature(t testing.TB, priv crypto.Signer, app string, flags byte, counter uint32, data []byte) []byte {
	t.Helper()
	a, m := sha256.Sum256([]byte(app)), sha256.Sum256(data)
	signed := binary.BigEndian.AppendUint32(append(a[:], flags), counter)
	signed = append(signed, m[:]...)
	var sig []byte
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		sig = AppendString(AppendString(nil, KeyTypeSKED25519), ed25519.Sign(k, signed))
	case *ecdsa.PrivateKey:
		h := sha256.Sum256(signed)
		r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = AppendString(AppendString(nil, KeyTypeSKECDSA), AppendMpint(AppendMpint(nil, r.Bytes()), s.Bytes()))
	}
	return binary.BigEndian.AppendUint32(append(sig, flags), counter)
}

func securityKeys(t testing.TB) map[string]struct {
	priv crypto.Signer
	pub  *PublicKey
} {
	t.Helper()
	edPub, ed, _ := ed25519.GenerateKey(nil)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	point, _ := ec.PublicKey.ECDH()
	out := map[string]struct {
		priv crypto.Signer
		pub  *PublicKey
	}{}
	for typ, blob := range map[string][]byte{
		KeyTypeSKED25519: AppendString(AppendString(nil, KeyTypeSKED25519), []byte(edPub)),
		KeyTypeSKECDSA:   AppendString(AppendString(AppendString(nil, KeyTypeSKECDSA), "nistp256"), point.Bytes()),
	} {
		pub, err := ParsePublicKey(AppendString(blob, "ssh:"))
		if err != nil {
			t.Fatal(err)
		}
		var priv crypto.Signer = ed
		if typ == KeyTypeSKECDSA {
			priv = ec
		}
		out[typ] = struct {
			priv crypto.Signer
			pub  *PublicKey
		}{priv, pub}
	}
	return out
}

func TestSecurityKeySignature(t *testing.T) {
	for typ, k := range securityKeys(t) {
		for _, flags := range []byte{0, 1, 4, 5} {
			sig := securityKeySignature(t, k.priv, "ssh:", flags, 9, []byte("data"))
			res, err := k.pub.VerifySignature([]byte("data"), sig, []string{typ}, nil, time.Time{})
			if err != nil || res.UserPresent != (flags&1 != 0) || res.UserVerified != (flags&4 != 0) || res.Counter != 9 {
				t.Fatalf("%s flags %d: %+v, %v", typ, flags, res, err)
			}
			for name, bad := range map[string][]byte{
				"flags":       append(bytes.Clone(sig[:len(sig)-5]), flags^1, 0, 0, 0, 9),
				"counter":     append(bytes.Clone(sig[:len(sig)-1]), 10),
				"trailing":    append(bytes.Clone(sig), 0),
				"application": securityKeySignature(t, k.priv, "ssh:other", flags, 9, []byte("data")),
			} {
				if _, err := k.pub.VerifySignature([]byte("data"), bad, []string{typ}, nil, time.Time{}); err == nil {
					t.Fatalf("%s: accepted with altered %s", typ, name)
				}
			}
		}
	}
}

func TestPlainSignatureRules(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	// A signature whose first byte is zero may be sent without it.
	var data, sig []byte
	for i := 0; ; i++ {
		data = binary.BigEndian.AppendUint32(nil, uint32(i))
		d := sha256.Sum256(data)
		sig, err = rsa.SignPKCS1v15(nil, priv, crypto.SHA256, d[:])
		if err != nil {
			t.Fatal(err)
		}
		if sig[0] == 0 {
			break
		}
	}
	blob := func(alg string, v []byte) []byte { return AppendString(AppendString(nil, alg), v) }
	for _, v := range [][]byte{sig, sig[1:]} {
		if _, err := pub.VerifySignature(data, blob(SignatureRSASHA256, v), SignatureAlgorithms(), nil, time.Time{}); err != nil {
			t.Fatal(len(v), err)
		}
	}
	for name, c := range map[string]struct {
		blob []byte
		want error
	}{
		"too long":         {blob(SignatureRSASHA256, append([]byte{0}, sig...)), errs.ErrTampered},
		"other hash":       {blob(SignatureRSASHA512, sig), errs.ErrTampered},
		"other kind":       {blob(KeyTypeED25519, sig), errs.ErrPolicy},
		"sha1 not named":   {blob(KeyTypeRSA, sig), errs.ErrPolicy},
		"certificate name": {blob("rsa-sha2-256-cert-v01@openssh.com", sig), errs.ErrUnsupported},
		"empty":            {nil, errs.ErrFormat},
	} {
		if _, err := pub.VerifySignature(data, c.blob, []string{SignatureRSASHA256, SignatureRSASHA512, KeyTypeED25519 + "x"}, nil, time.Time{}); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := pub.VerifySignature(data, blob(KeyTypeED25519, sig), SignatureAlgorithms(), nil, time.Time{}); !errors.Is(err, errs.ErrTampered) {
		t.Errorf("another kind of key: %v", err)
	}
}

func TestDSAOnlyByName(t *testing.T) {
	line := read(t, "dsa.pub")
	if _, err := ParseAuthorizedKey(line); !errors.Is(err, errs.ErrUnsupported) {
		t.Fatal("ParseAuthorizedKey:", err)
	}
	pub, err := ParseDSAAuthorizedKey(line)
	if err != nil || pub.Type != KeyTypeDSA || pub.Bits() != 1024 {
		t.Fatal(pub, err)
	}
	if _, err := ParsePublicKey(pub.Blob); !errors.Is(err, errs.ErrUnsupported) {
		t.Fatal("ParsePublicKey:", err)
	}
	for file, pass := range map[string]string{"dsa": "", "dsa-enc": "test passphrase"} {
		data := read(t, file)
		if _, err := ParsePrivateKey(data, []byte(pass), policy.Limits{}); !errors.Is(err, errs.ErrUnsupported) {
			t.Fatal("ParsePrivateKey:", err)
		}
		k, err := ParseDSAPrivateKey(data, []byte(pass), policy.Limits{})
		if err != nil || !bytes.Equal(k.PublicKey.Blob, pub.Blob) || len(k.Warnings) == 0 {
			t.Fatal(file, err)
		}
	}
	if _, err := ParseDSAPrivateKey(read(t, "ed25519"), nil, policy.Limits{}); err == nil {
		t.Fatal("another key type read")
	}
	if _, err := ParseDSAPrivateKey(read(t, "dsa-enc"), []byte("wrong"), policy.Limits{}); !errors.Is(err, errs.ErrPassphrase) {
		t.Fatal(err)
	}
}

func issue(t testing.TB, ca crypto.Signer, template *CertificateTemplate) (*Certificate, error) {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(nil)
	key, err := NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return IssueCertificate(key, ca, template)
}

func user() *CertificateTemplate {
	return &CertificateTemplate{CertType: UserCertificate, Serial: 7, KeyID: "alice", Principals: []string{"alice"}, NeverExpires: true}
}

func TestIssue(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(nil)
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	authorities := map[string]crypto.Signer{KeyTypeED25519: ed, SignatureRSASHA512: r}
	for name, c := range map[string]elliptic.Curve{KeyTypeECDSAP256: elliptic.P256(), KeyTypeECDSAP384: elliptic.P384(), KeyTypeECDSAP521: elliptic.P521()} {
		k, _ := ecdsa.GenerateKey(c, rand.Reader)
		authorities[name] = k
	}
	for alg, ca := range authorities {
		force, err := ForceCommandOption("/bin/true")
		if err != nil {
			t.Fatal(err)
		}
		from, err := SourceAddressOption("192.0.2.0/24", "2001:db8::1", "10.0.0.0/8")
		if err != nil {
			t.Fatal(err)
		}
		template := user()
		template.CriticalOptions = []Option{from, force}
		template.Extensions = StandardUserExtensions()
		template.ValidAfter = time.Unix(1000, 0)
		c, err := issue(t, ca, template)
		if err != nil {
			t.Fatal(alg, err)
		}
		if c.SignatureAlgorithm != alg || c.Serial != 7 || c.ValidAfter != 1000 || len(c.Extensions) != 5 || c.CriticalOptions[0].Name != OptionForceCommand {
			t.Fatalf("%s: %+v", alg, c)
		}
		back, err := ParseAuthorizedCertificate(c.MarshalAuthorizedKey())
		if err != nil || back.VerifySignature() != nil {
			t.Fatal(alg, err)
		}
		for i := range c.Blob {
			bad := bytes.Clone(c.Blob)
			bad[i] ^= 1
			if got, err := ParseStrictCertificate(bad); err == nil && got.VerifySignature() == nil {
				t.Fatalf("%s: accepted with byte %d altered", alg, i)
			}
		}
	}

	many := make([]string, 257)
	for i := range many {
		many[i] = "p"
	}
	for name, change := range map[string]func(*CertificateTemplate){
		"no principals": func(c *CertificateTemplate) { c.Principals = nil },
		"any and named": func(c *CertificateTemplate) { c.AnyPrincipal = true },
		"no end":        func(c *CertificateTemplate) { c.NeverExpires = false },
		"two ends":      func(c *CertificateTemplate) { c.ValidBefore = time.Now() },
		"empty period": func(c *CertificateTemplate) {
			c.NeverExpires, c.ValidBefore, c.ValidAfter = false, time.Unix(5, 0), time.Unix(5, 0)
		},
		"too many":      func(c *CertificateTemplate) { c.Principals = many },
		"NUL principal": func(c *CertificateTemplate) { c.Principals = []string{"a\x00b"} },
		"NUL key id":    func(c *CertificateTemplate) { c.KeyID = "a\x00b" },
		"twice":         func(c *CertificateTemplate) { c.Extensions = []Option{{Name: "a"}, {Name: "a"}} },
		"no type":       func(c *CertificateTemplate) { c.CertType = 0 },
		"bad force": func(c *CertificateTemplate) {
			c.CriticalOptions = []Option{{Name: OptionForceCommand, Data: []byte("ls")}}
		},
	} {
		template := user()
		change(template)
		if _, err := issue(t, ed, template); err == nil {
			t.Error(name, "was issued")
		}
	}
}

// faultySigner signs something else than it is asked to.
type faultySigner struct{ ed25519.PrivateKey }

func (f faultySigner) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return f.PrivateKey.Sign(random, message[1:], opts)
}

func TestFaultyAuthority(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(nil)
	if _, err := issue(t, faultySigner{ed}, user()); !errors.Is(err, errs.ErrTampered) {
		t.Fatal(err)
	}
}

func TestStrictCertificate(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(nil)
	c, err := issue(t, ed, user())
	if err != nil {
		t.Fatal(err)
	}
	// The same certificate with a NUL in the key id, signed again.
	bad := bytes.Replace(c.signed, []byte("\x00\x00\x00\x05alice"), []byte("\x00\x00\x00\x05al\x00ce"), 1)
	bad = AppendString(bytes.Clone(bad), AppendString(AppendString(nil, KeyTypeED25519), ed25519.Sign(ed, bad)))
	loose, err := ParseCertificate(bad)
	if err != nil {
		t.Fatal(err)
	}
	if err := loose.VerifySignature(); !errors.Is(err, errs.ErrFormat) {
		t.Fatal("verify:", err)
	}
	if _, err := ParseStrictCertificate(bad); !errors.Is(err, errs.ErrFormat) {
		t.Fatal("strict parse:", err)
	}
}

func TestRevocationListFromSSHKeygen(t *testing.T) {
	l, err := ParseRevocationList(read(t, "openssh.krl"), RevocationLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if l.Version != 3 {
		t.Error("version", l.Version)
	}
	line := func(name string) *PublicKey {
		k, err := ParseAuthorizedKey(read(t, name))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	ca := line("krl-ca.pub")
	if err := l.Check(line("krl-revoked.pub")); !errors.Is(err, ErrRevoked) {
		t.Error("revoked key:", err)
	}
	if err := l.Check(ca); err != nil {
		t.Error("the authority:", err)
	}
	cert, err := ParseAuthorizedCertificate(read(t, "krl-cert7.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.CheckCertificate(cert); err != nil {
		t.Error("serial 7:", err)
	}
	for serial, revoked := range map[uint64]bool{0: false, 4: false, 5: true, 6: false, 99: false, 100: true, 200: true, 201: false, 1000: true, 1001: false, 1008: true, 1009: true, 1012: false, 1013: true, 1014: false} {
		c := *cert
		c.Serial = serial
		if got := errors.Is(l.CheckCertificate(&c), ErrRevoked); got != revoked {
			t.Error("serial", serial, got)
		}
	}
	c := *cert
	c.KeyID = "mallory"
	if !errors.Is(l.CheckCertificate(&c), ErrRevoked) {
		t.Error("key id")
	}
	c.SignatureKey = line("krl-revoked.pub")
	c.KeyID = "other"
	if !errors.Is(l.CheckCertificate(&c), ErrRevoked) {
		t.Error("revoked authority")
	}
	var why *RevokedError
	if !errors.As(l.CheckCertificate(&c), &why) || why.Reason != RevokedAuthority || !errors.Is(why, errs.ErrPolicy) {
		t.Error("reason:", why)
	}
	var none *RevocationList
	if none.Check(ca) == nil || none.CheckCertificate(cert) == nil {
		t.Error("no list is not \"not revoked\"")
	}
}

func TestRevocationListUpdate(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(nil)
	c, err := issue(t, ed, user())
	if err != nil {
		t.Fatal(err)
	}
	l := &RevocationList{Comment: "test"}
	if l.CheckCertificate(c) != nil {
		t.Fatal("an empty list revokes")
	}
	for _, s := range [][2]uint64{{50, 60}, {10, 20}, {21, 30}, {1<<64 - 1, 1<<64 - 1}, {7, 7}} {
		if err := l.RevokeSerials(c.SignatureKey, s[0], s[1]); err != nil {
			t.Fatal(err)
		}
		if s[0] == 10 && !errors.Is(l.CheckCertificate(&Certificate{Key: c.Key, SignatureKey: c.SignatureKey, Serial: 55}), ErrRevoked) {
			t.Fatal("unsorted list")
		}
	}
	if l.RevokeSerials(nil, 0, 4) == nil || l.RevokeSerials(nil, 5, 4) == nil || l.RevokeKeyID(nil, "a\x00") == nil {
		t.Fatal("a bad entry was taken")
	}
	if err := l.RevokeKey(c.Key, SHA1Fingerprint); err != nil {
		t.Fatal(err)
	}
	if l.RevokeFingerprint(make([]byte, 16)) == nil || l.RevokeFingerprint(make([]byte, 32)) != nil {
		t.Fatal("fingerprint length")
	}
	if err := l.AddExtension(nil, "a@example.org", []byte("1")); err != nil {
		t.Fatal(err)
	}
	if err := l.AddExtension(c.SignatureKey, "b@example.org", nil); err != nil {
		t.Fatal(err)
	}
	out, err := l.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRevocationList(out, RevocationLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(back.CheckCertificate(c), ErrRevoked) || !errors.Is(back.Check(c.Key), ErrRevoked) || back.Comment != "test" {
		t.Fatal("not revoked after writing")
	}
	got := back.Contents()
	if len(got.Extensions) != 1 || len(got.Authorities) != 1 || len(got.Authorities[0].Extensions) != 1 || len(got.SHA1) != 1 || len(got.SHA256) != 1 {
		t.Fatalf("contents: %+v", got)
	}
	// 7, 10-30, 50-60 and the greatest number.
	if len(got.Authorities[0].Serials) != 4 || got.Authorities[0].Serials[1] != (SerialRange{10, 30}) {
		t.Fatalf("serials: %+v", got.Authorities[0].Serials)
	}
	if _, err := ParseRevocationList(out, RevocationLimits{MaxRecords: 2}); !errors.Is(err, errs.ErrLimit) {
		t.Fatal("records:", err)
	}
	if _, err := ParseRevocationList(out, RevocationLimits{MaxSize: len(out) - 1}); !errors.Is(err, errs.ErrLimit) {
		t.Fatal("size:", err)
	}
}

func TestRevocationListRefused(t *testing.T) {
	header := func() []byte {
		b := binary.BigEndian.AppendUint32([]byte(krlMagic), 1)
		b = append(b, make([]byte, 24)...)
		return AppendString(AppendString(b, ""), "")
	}
	number := func(n ...uint64) (b []byte) {
		for _, v := range n {
			b = binary.BigEndian.AppendUint64(b, v)
		}
		return b
	}
	cert := func(typ byte, body []byte) []byte {
		return appendSection(header(), sectionCertificates, appendSection(AppendString(AppendString(nil, ""), ""), typ, body))
	}
	key, err := ParseAuthorizedKey(read(t, "rsa.pub"))
	if err != nil {
		t.Fatal(err)
	}
	r := NewReader(key.Blob)
	r.Bytes()
	keys := func(blob []byte) []byte { return appendSection(header(), sectionKeys, AppendString(nil, blob)) }
	extension := func(critical byte) []byte {
		return AppendString(append(AppendString(nil, "x@example.org"), critical), "")
	}
	for name, list := range map[string][]byte{
		"section":            appendSection(header(), 9, nil),
		"subsection":         cert(0x30, nil),
		"critical extension": appendSection(header(), sectionExtension, extension(1)),
		"serial zero":        cert(certSerialList, number(1, 0)),
		"range from zero":    cert(certSerialRange, number(0, 4)),
		"reversed range":     cert(certSerialRange, number(5, 4)),
		"bitmap holds zero":  cert(certSerialBitmap, AppendMpint(number(0), []byte{1})),
		"bitmap wraps":       cert(certSerialBitmap, AppendMpint(number(1<<64-1), []byte{2})),
		"bitmap too long":    cert(certSerialBitmap, AppendMpint(number(1), bytes.Repeat([]byte{1}, 2049))),
		"key id with NUL":    cert(certKeyID, AppendString(nil, "a\x00")),
		"short hash":         appendSection(header(), sectionSHA256, AppendString(nil, make([]byte, 20))),
		"alias":              keys(append(AppendString(nil, SignatureRSASHA256), r.b...)),
		"certificate":        keys(AppendString(nil, "ssh-ed25519-cert-v01@openssh.com")),
		"cut key":            keys(key.Blob[:len(key.Blob)-1]),
		"version":            append([]byte(krlMagic), 0, 0, 0, 2),
	} {
		if _, err := ParseRevocationList(list, RevocationLimits{}); err == nil {
			t.Error(name, "was read")
		}
	}
	for name, list := range map[string][]byte{
		"nothing":            header(),
		"optional extension": appendSection(header(), sectionExtension, extension(0)),
		"unknown key type":   keys(AppendString(nil, "ssh-new@example.org")),
		"signed":             AppendString(appendSection(header(), sectionSignature, key.Blob), "sig"),
	} {
		l, err := ParseRevocationList(list, RevocationLimits{})
		if err != nil {
			t.Error(name, err)
		} else if l.UnverifiedSignature != (name == "signed") {
			t.Error(name, "signature flag")
		}
	}
}

func FuzzRevocationList(f *testing.F) {
	f.Add(read(f, "openssh.krl"))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := ParseRevocationList(data, RevocationLimits{MaxSize: 1 << 16, MaxRecords: 1 << 12})
		if err != nil {
			return
		}
		out, err := l.Marshal()
		if err != nil {
			if !validName(l.Comment) || errors.Is(err, errs.ErrLimit) {
				return
			}
			t.Fatal(err)
		}
		if _, err := ParseRevocationList(out, RevocationLimits{}); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzVerifySignature(f *testing.F) {
	cases := webAuthnCases(f)
	for _, c := range cases {
		f.Add(c.key.Blob, c.data, c.signature)
	}
	for _, k := range securityKeys(f) {
		f.Add(k.pub.Blob, []byte("data"), securityKeySignature(f, k.priv, "ssh:", 1, 1, []byte("data")))
	}
	algorithms := append(SignatureAlgorithms(), KeyTypeRSA, KeyTypeDSA)
	f.Fuzz(func(t *testing.T, key, data, sig []byte) {
		k, err := parseAnyPublicKey(key)
		if err != nil {
			return
		}
		if res, err := k.VerifySignature(data, sig, algorithms, nil, time.Time{}); (res == nil) == (err == nil) {
			t.Fatal("result and error disagree")
		}
	})
}

func FuzzStrictCertificate(f *testing.F) {
	for _, name := range []string{"ed25519-cert.pub", "ecdsa-cert.pub", "krl-cert7.pub"} {
		c, err := ParseAuthorizedCertificate(read(f, name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(c.Blob)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := ParseDSACertificate(data)
		if err != nil {
			return
		}
		if _, err := ParseDSACertificate(c.Blob); err != nil {
			t.Fatal(err)
		}
		c.VerifySignature()
	})
}

func FuzzDSAKeys(f *testing.F) {
	f.Add(read(f, "dsa"))
	k, err := ParseDSAAuthorizedKey(read(f, "dsa.pub"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(k.Blob)
	f.Fuzz(func(t *testing.T, data []byte) {
		if k, err := ParseDSAPublicKey(data); err == nil && !bytes.Equal(k.Blob, data) {
			t.Fatal("other blob")
		}
		ParseDSAPrivateKey(data, nil, policy.Limits{})
	})
}
