package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"testing"
)

// rsaAgent stands for a gpg-agent holding priv. A card removes the PKCS #1
// v1.5 padding itself and says so; otherwise the agent returns the whole
// result of the private-key operation.
func rsaAgent(t *testing.T, priv *rsa.PrivateKey, card bool) *GPGRSAKey {
	var sent []byte
	dial := gpgScript(func(line string) string {
		switch {
		case line == "PKDECRYPT":
			sent = nil
			return "INQUIRE CIPHERTEXT\n"
		case strings.HasPrefix(line, "D "):
			sent, _ = unescape(sent, []byte(line[2:]))
			return ""
		case line == "END":
			s, err := parseSexp(sent)
			if err != nil {
				return "ERR 1 bad\n"
			}
			c, ok := s.child("rsa").value("a")
			if !ok {
				return "ERR 1 bad\n"
			}
			var out []byte
			status := ""
			if card {
				if out, err = rsa.DecryptPKCS1v15(nil, priv, c); err != nil {
					return "ERR 100663425 Card error\n"
				}
				status = "S PADDING 0\n"
			} else {
				out = new(big.Int).Exp(new(big.Int).SetBytes(c), priv.D, priv.N).Bytes()
			}
			return status + string(dataLines(append(atom([]byte("("), []byte("value")), append(atom(nil, out), ')')...))) + "OK\n"
		}
		return "OK\n"
	})
	client := NewGPG(GPGOptions{NoForwardEnvironment: true, Dial: dial})
	return &GPGRSAKey{gpgKey{gpg: client, ctx: context.Background(), grip: strings.Repeat("A", 40), public: &priv.PublicKey}, &standInCache{}}
}

func TestSmartCardDecrypt(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef")
	good, err := rsa.EncryptPKCS1v15(rand.Reader, &priv.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	long, err := rsa.EncryptPKCS1v15(rand.Reader, &priv.PublicKey, append(key, key...))
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Repeat([]byte{1}, priv.Size())
	session := &rsa.PKCS1v15DecryptOptions{SessionKeyLen: len(key)}
	for _, card := range []bool{false, true} {
		for _, opts := range []crypto.DecrypterOpts{nil, session} {
			got, err := rsaAgent(t, priv, card).Decrypt(nil, good, opts)
			if err != nil || !bytes.Equal(got, key) {
				t.Fatal("card", card, strconv.Quote(string(got)), err)
			}
		}
	}
	// A software key gives the same stand-in every time.
	software := rsaAgent(t, priv, false)
	a, errA := software.Decrypt(nil, bad, session)
	b, errB := software.Decrypt(nil, bad, session)
	if errA != nil || errB != nil || len(a) != len(key) || !bytes.Equal(a, b) {
		t.Fatal(errA, errB)
	}
	// A card has no secret to make one from.
	for _, ciphertext := range [][]byte{bad, long} {
		if got, err := rsaAgent(t, priv, true).Decrypt(nil, ciphertext, session); err == nil || got != nil {
			t.Fatal("a stand-in from nowhere", err)
		}
		k := rsaAgent(t, priv, true)
		k.gpg.opts.StandInSecret = make([]byte, 32)
		got, err := k.Decrypt(nil, ciphertext, session)
		if err != nil || len(got) != len(key) || bytes.Equal(got, key) {
			t.Fatal("configured stand-in", err)
		}
	}
}

// Some agents answer READKEY for a key they lack with an unrelated code.
func TestUnknownKeygrip(t *testing.T) {
	for have, want := range map[string]Reason{"ERR 67108881 No secret key\n": KeyNotFound, "OK\n": Refused,
		"ERR 67108963 Operation cancelled\n": Refused} {
		client := NewGPG(GPGOptions{NoForwardEnvironment: true, Dial: gpgScript(func(line string) string {
			switch {
			case strings.HasPrefix(line, "READKEY "):
				return "ERR 67109125 Invalid value passed to IPC\n"
			case strings.HasPrefix(line, "HAVEKEY "):
				return have
			}
			return "OK\n"
		})})
		_, err := client.Key(context.Background(), strings.Repeat("A", 40))
		var e *Error
		if !errors.As(err, &e) || e.Reason != want {
			t.Errorf("HAVEKEY %q: %v", have, err)
		}
	}
}
