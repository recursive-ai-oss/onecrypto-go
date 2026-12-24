package openpgp

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// What is kept for a key answers only for the octets it was made from, and
// with the same results as keeping nothing.
func TestKeyMemo(t *testing.T) {
	made, err := Generate(&GenerateOptions{UserIDs: []string{"A <a@example.org>"}, Version: 4, Type: RSA3072})
	if err != nil {
		t.Fatal(err)
	}
	armored, err := made.ArmoredSecret()
	if err != nil {
		t.Fatal(err)
	}
	ring, err := ParseCertificates(armored, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	c := ring[0]
	k := c.Primary
	now := time.Now()
	valid := func() bool { return k.State(now, nil).Valid }
	if !valid() || len(k.memo.good) == 0 || !valid() {
		t.Fatal("a good key")
	}

	// A signature altered by the caller is verified anew, and refused.
	sig := c.UserIDs[0].Signatures[0]
	value := sig.MPIs[0].Bytes
	sig.MPIs[0].Bytes = bytes.Clone(value)
	sig.MPIs[0].Bytes[7] ^= 1
	if valid() {
		t.Fatal("an altered signature answered as the old one")
	}
	sig.MPIs[0].Bytes = value
	if !valid() {
		t.Fatal("restored")
	}
	// So is an altered signed text.
	id := c.UserIDs[0].ID
	c.UserIDs[0].ID = "B <b@example.org>"
	if valid() {
		t.Fatal("an altered user ID")
	}
	c.UserIDs[0].ID = id
	// Time and policy are judged afresh.
	if k.State(now.Add(-48*time.Hour), nil).Valid {
		t.Fatal("before the key was made")
	}
	strict := policy.Standard()
	strict.MinRSABitsExisting = 4096
	if k.State(now, strict).Valid {
		t.Fatal("a policy that refuses the key")
	}

	// Goroutines may use one certificate at once.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := newUnlocker(nil, &budget{}).private(k); err != nil || !valid() {
				t.Error("concurrent use", err)
			}
		}()
	}
	wg.Wait()

	// The built private key is reused, and only for the same secret.
	open := func() (any, error) { return newUnlocker(nil, &budget{}).private(k) }
	first, err := open()
	if err != nil {
		t.Fatal(err)
	}
	second, err := open()
	if err != nil || first.(*rsa.PrivateKey) != second.(*rsa.PrivateKey) {
		t.Fatal("not kept", err)
	}
	fresh, err := parsePrivate(k.Public, k.Secret.Data[:len(k.Secret.Data)-2])
	if err != nil || !fresh.(*rsa.PrivateKey).Equal(first.(*rsa.PrivateKey)) {
		t.Fatal("differs from a fresh one", err)
	}
	data := k.Secret.Data
	// Two octets of one value changed so that the checksum still holds.
	altered := bytes.Clone(data)
	i := 20 // inside d, the first value
	for altered[i] == 0xff || altered[i+1] == 0 {
		i++
	}
	altered[i]++
	altered[i+1]--
	k.Secret.Data = altered
	if _, err := open(); err == nil {
		t.Fatal("an altered secret answered with the old key")
	}
	k.Secret.Data = data
	n := k.Public.MPIs[0].Bytes
	k.Public.MPIs[0] = packet.NewMPI(append(bytes.Clone(n[:len(n)-1]), n[len(n)-1]^2))
	if _, err := open(); err == nil {
		t.Fatal("an altered public key answered with the old key")
	}
}

func TestKeyMemoBound(t *testing.T) {
	m := &keyMemo{}
	for i := range 2 * maxGoodSignatures {
		m.remember([32]byte{byte(i), byte(i >> 8)}, nil)
	}
	if len(m.good) != maxGoodSignatures {
		t.Fatal(len(m.good))
	}
	var none *keyMemo
	none.remember([32]byte{}, nil)
	if known, _ := none.recall([32]byte{}); known {
		t.Fatal("nothing is kept")
	}
}

// Elliptic curve keys are kept the same way, and what is kept signs and
// decrypts as a fresh one would.
func TestKeyMemoCurve25519(t *testing.T) {
	made, err := Generate(&GenerateOptions{UserIDs: []string{"A <a@example.org>"}, Version: 4, Type: Curve25519})
	if err != nil {
		t.Fatal(err)
	}
	armored, err := made.ArmoredSecret()
	if err != nil {
		t.Fatal(err)
	}
	ring, err := ParseCertificates(armored, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range ring[0].Keys() {
		open := func() (any, error) { return newUnlocker(nil, &budget{}).private(k) }
		first, err := open()
		if err != nil {
			t.Fatal(err)
		}
		if second, err := open(); err != nil || !reflect.DeepEqual(first, second) || k.memo.private.Load().key == nil {
			t.Fatal("not kept", err)
		}
		data := k.Secret.Data
		altered := bytes.Clone(data)
		// Inside the scalar, with the checksum still holding.
		i := 10
		for altered[i] == 0xff || altered[i+1] == 0 {
			i++
		}
		altered[i]++
		altered[i+1]--
		k.Secret.Data = altered
		if _, err := open(); err == nil {
			t.Fatal("an altered secret answered with the old key")
		}
		k.Secret.Data = data
		if _, err := open(); err != nil {
			t.Fatal(err)
		}
	}
}

// otherSigner claims one public key and signs with another.
type otherSigner struct {
	crypto.Signer
	claimed crypto.PublicKey
}

func (s otherSigner) Public() crypto.PublicKey { return s.claimed }

// A signer from outside is verified before its signature is released.
func TestSignVerifiesOutsideSigner(t *testing.T) {
	made, err := Generate(&GenerateOptions{UserIDs: []string{"A <a@example.org>"}, Version: 4, Type: Curve25519})
	if err != nil {
		t.Fatal(err)
	}
	priv, err := newUnlocker(nil, &budget{}).private(made.Primary)
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer := Signer{Certificate: made, Subkey: made.Primary, Key: otherSigner{other, priv.(ed25519.PrivateKey).Public()}}
	err = SignDetached(io.Discard, strings.NewReader("text"), []Signer{signer}, nil)
	if !errors.Is(err, onecrypto.ErrTampered) {
		t.Fatal(err)
	}
}
