package onecrypto_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/age"
	"recursiveai.org/go/onecrypto/agent"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/ocsp"
	"recursiveai.org/go/onecrypto/online"
	"recursiveai.org/go/onecrypto/online/acme"
	"recursiveai.org/go/onecrypto/online/azurekv"
	"recursiveai.org/go/onecrypto/online/cmp"
	"recursiveai.org/go/onecrypto/online/csc"
	"recursiveai.org/go/onecrypto/online/est"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/pkcs12"
	"recursiveai.org/go/onecrypto/pkcs8"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sshkey"
	"recursiveai.org/go/onecrypto/sshsig"
	"recursiveai.org/go/onecrypto/xmldsig"
)

// wholeOnly is a key that signs messages and cannot sign a digest, as an RSA
// or ECDSA key in an ssh-agent cannot. A lying one signs something else.
type wholeOnly struct {
	key  crypto.Signer
	lies bool
}

func (w wholeOnly) Public() crypto.PublicKey { return w.key.Public() }

func (w wholeOnly) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("this key cannot sign a digest")
}

func (w wholeOnly) SignMessage(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if w.lies {
		message = append(message, 0)
	}
	h := opts.HashFunc().New()
	h.Write(message)
	return w.key.Sign(random, h.Sum(nil), opts)
}

// Every package that has the message at hand gives it to such a key, and
// releases nothing that does not verify.
func TestWholeMessageKeys(t *testing.T) {
	for name, key := range map[string]crypto.Signer{
		"RSA":   must(rsa.GenerateKey(rand.Reader, 2048)),
		"ECDSA": must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader)),
	} {
		root := must(pkix.CreateRoot(must(pkix.ParseNameString("CN=a")), key, time.Now().Add(-time.Hour), 2, nil))
		certificate := must(x509.ParseCertificate(root.Raw))
		content := []byte("content")
		for use, sign := range map[string]func(crypto.Signer) error{
			"cms": func(k crypto.Signer) error {
				for _, bare := range []bool{false, true} {
					msg, err := cms.SignBytes(content, []cms.Signer{{Certificate: certificate, Key: k, NoSignedAttributes: bare}}, nil)
					if err != nil {
						return err
					}
					if _, _, err := cms.VerifyBytes(msg, &cms.VerifyOptions{SignatureOnly: true}); err != nil {
						t.Fatal(name, "cms", err)
					}
				}
				return nil
			},
			"xmldsig": func(k crypto.Signer) error {
				signed, err := xmldsig.Sign([]byte("<a>b</a>"), xmldsig.Signer{Certificate: certificate, Key: k}, nil)
				if err == nil {
					_, err := xmldsig.Verify(signed, &xmldsig.VerifyOptions{SignatureOnly: true})
					if err != nil {
						t.Fatal(name, "xmldsig", err)
					}
				}
				return err
			},
			"sshsig": func(k crypto.Signer) error {
				sig, err := sshsig.Sign(bytes.NewReader(content), k, "file", nil)
				if err == nil {
					if _, err := must(sshsig.Parse(sig)).VerifySignatureOnly(bytes.NewReader(content), "file", nil); err != nil {
						t.Fatal(name, "sshsig", err)
					}
				}
				return err
			},
			"pkix": func(k crypto.Signer) error {
				c, err := pkix.CreateRoot(must(pkix.ParseNameString("CN=a")), k, time.Now(), 2, nil)
				if err == nil && !c.SelfSigned() {
					t.Fatal(name, "pkix: the certificate does not verify")
				}
				return err
			},
			"ocsp": func(k crypto.Signer) error {
				_, err := ocsp.CreateRequest(root, []*pkix.Certificate{root}, &ocsp.RequestOptions{Key: k, SignerCertificate: root})
				return err
			},
			"scheme": func(k crypto.Signer) error {
				_, err := must(onecrypto.DefaultScheme(k.Public())).Sign(k, content)
				return err
			},
			"openpgp v4": signOpenPGP(t, name, content, 4),
			"openpgp v6": signOpenPGP(t, name, content, 6),
		} {
			if err := sign(wholeOnly{key: key}); err != nil {
				t.Error(name, use, err)
			}
			if err := sign(wholeOnly{key: key, lies: true}); err == nil {
				t.Error(name, use, "released a signature over something else")
			}
		}
	}
}

// agreer is refusing without a Decrypt method, as a key for ECDH is.
type agreer struct{ r refusing }

func (a agreer) Public() crypto.PublicKey            { return a.r.pub }
func (a agreer) SharedSecret([]byte) ([]byte, error) { return nil, a.r.err }

// refusing is a key held elsewhere that fails with err.
type refusing struct {
	pub crypto.PublicKey
	err error
}

func (r refusing) Public() crypto.PublicKey { return r.pub }
func (r refusing) Decrypt(io.Reader, []byte, crypto.DecrypterOpts) ([]byte, error) {
	return nil, r.err
}
func (r refusing) SharedSecret([]byte) ([]byte, error) { return nil, r.err }

// A key that was never asked to work is reported; every other failure of a key
// stays the one decryption error.
func TestKeyUnavailable(t *testing.T) {
	unreached := fmt.Errorf("no token: %w", onecrypto.ErrKeyUnavailable)
	refused := errors.New("the service said no")
	rsaKey := must(rsa.GenerateKey(rand.Reader, 2048))
	ecKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	for _, c := range []struct {
		name      string
		key       crypto.Signer
		recipient cms.Recipient
	}{
		{"PKCS1v15", rsaKey, cms.Recipient{PKCS1v15: true}},
		{"OAEP", rsaKey, cms.Recipient{}},
		{"ECDH", ecKey, cms.Recipient{}},
	} {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		certificate := must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, template, template, c.key.Public(), c.key))))
		c.recipient.Certificate = certificate
		msg := must(cms.EncryptBytes([]byte("content"), []cms.Recipient{c.recipient}, nil))
		for _, failure := range []error{unreached, refused, context.Canceled} {
			var held crypto.PrivateKey = refusing{c.key.Public(), failure}
			if c.name == "ECDH" {
				held = agreer{refusing{must(ecKey.PublicKey.ECDH()), failure}}
			}
			_, _, err := cms.DecryptBytes(msg, []cms.RecipientKey{{Certificate: certificate, Key: held}}, nil)
			checkFailure(t, "cms "+c.name, err, failure, unreached)
		}
	}

	certificate := must(openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"a"}}))
	subkey := certificate.EncryptionKeys(time.Now(), policy.Standard())[0]
	msg := must(openpgp.EncryptBytes([]byte("content"), openpgp.Keyring{certificate}, nil))
	for _, failure := range []error{unreached, refused} {
		_, _, err := openpgp.DecryptBytes(msg, nil, &openpgp.DecryptOptions{
			External: []openpgp.DecryptionKey{{Subkey: subkey, Agreer: refusing{nil, failure}}}})
		if failure == unreached {
			checkFailure(t, "openpgp", err, failure, unreached)
		} else if err == nil || errors.Is(err, onecrypto.ErrKeyUnavailable) || errors.Is(err, refused) {
			t.Error("openpgp: a refusal gave", err)
		}
	}
}

func checkFailure(t *testing.T, what string, err, failure, unreached error) {
	t.Helper()
	if failure == unreached {
		if !errors.Is(err, onecrypto.ErrKeyUnavailable) || errors.Is(err, onecrypto.ErrTampered) {
			t.Error(what+": an unreachable key gave", err)
		}
		return
	}
	if err != onecrypto.ErrDecryption {
		t.Error(what+": a failed operation gave", err)
	}
}

// Printing or encoding a value that holds a passphrase, password, key or token
// shows none of it.
func TestOptionsHideSecrets(t *testing.T) {
	const secret = "hunter2-hunter2-hunter2"
	b := []byte(secret)
	header := map[string][]string{"Authorization": {"Bearer " + secret}}
	for _, v := range []any{
		pkcs8.PrivateKeyInfo{PrivateKey: b, Raw: b},
		pkcs12.Secret{Value: b},
		age.Passphrase{Secret: b},
		sshkey.PrivateKey{Key: ed25519.PrivateKey(b), KeyHandle: b},
		openpgp.SessionKey{Key: b},
		onecrypto.LoadOptions{Passphrase: b},
		cms.RecipientKey{KEK: b, Password: b, StandInSecret: b},
		cms.Recipient{KEK: b, Password: b},
		openpgp.DecryptOptions{Passwords: [][]byte{b}, SessionKey: &openpgp.SessionKey{Key: b}},
		openpgp.EncryptOptions{Passwords: [][]byte{b}},
		openpgp.GenerateOptions{Passphrase: b},
		openpgp.EditOptions{NewPassphrase: b},
		agent.GPGOptions{StandInSecret: b},
		*agent.NewGPG(agent.GPGOptions{StandInSecret: b}),
		online.Request{Header: header, Body: b},
		online.Response{Header: header, Body: b},
		online.Exchange{Header: header, Body: b},
		online.CacheEntry{Header: header, Body: b},
		online.TSA{Header: header},
		online.VKSStatus{Token: secret},
		azurekv.Options{StandInSecret: b},
		cmp.Protection{Secret: b},
		cmp.Client{Protection: cmp.Protection{Secret: b}},
		csc.AuthValue{Value: secret},
		est.Client{Authorization: secret},
		est.KeyResponse{PrivateKey: b},
		acme.AccountOptions{ExternalMACKey: b},
	} {
		// Through a pointer too.
		boxed := reflect.New(reflect.TypeOf(v))
		boxed.Elem().Set(reflect.ValueOf(v))
		for _, x := range []any{v, boxed.Interface()} {
			for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
				if got := fmt.Sprintf(format, x); leaks(got, secret) {
					t.Errorf("%T with %s: %s", x, format, got)
				}
			}
		}
		// csc.AuthValue is sent to the service as JSON, and the recorded and
		// cached forms are storage.
		switch v.(type) {
		case csc.AuthValue, online.Exchange, online.CacheEntry:
			continue
		}
		if encoded, err := json.Marshal(v); err == nil && leaks(string(encoded), secret) {
			t.Errorf("%T as JSON: %s", v, encoded)
		}
	}
}

// leaks looks for the secret as text, as the numbers of its octets and in
// base64.
func leaks(s, secret string) bool {
	octets := fmt.Sprint([]byte(secret[:4]))
	return strings.Contains(s, secret[:7]) || strings.Contains(s, strings.Trim(octets, "[]")) ||
		strings.Contains(s, "0x68, 0x75, 0x6e") || strings.Contains(s, "aHVudGVy")
}

func signOpenPGP(t *testing.T, name string, content []byte, version int) func(crypto.Signer) error {
	return func(k crypto.Signer) error {
		c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"a"}, PrimaryKey: k,
			Usage: openpgp.UsageCertify | openpgp.UsageSign, Version: version})
		if err != nil {
			return err
		}
		for _, text := range []bool{false, true} {
			so := &openpgp.SignOptions{Text: text}
			signers := []openpgp.Signer{{Certificate: c, Key: k}}
			msg, err := openpgp.SignBytes(content, signers, so)
			if err != nil {
				return err
			}
			vo := &openpgp.VerifyOptions{Signers: openpgp.Keyring{c}}
			if _, _, err := openpgp.VerifyBytes(msg, vo); err != nil {
				t.Fatal(name, "openpgp", err)
			}
			var detached bytes.Buffer
			if err := openpgp.SignDetached(&detached, bytes.NewReader(content), signers, so); err != nil {
				return err
			}
			if _, err := openpgp.VerifyDetached(&detached, bytes.NewReader(content), vo); err != nil {
				t.Fatal(name, "openpgp detached", err)
			}
			var clear bytes.Buffer
			if err := openpgp.SignCleartext(&clear, bytes.NewReader(content), signers, nil); err != nil {
				return err
			}
			if _, err := openpgp.VerifyCleartext(io.Discard, &clear, vo); err != nil {
				t.Fatal(name, "openpgp cleartext", err)
			}
		}
		return nil
	}
}
