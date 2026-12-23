package bench

import (
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	c44 "github.com/cloudflare/circl/sign/mldsa/mldsa44"
	c65 "github.com/cloudflare/circl/sign/mldsa/mldsa65"
	c87 "github.com/cloudflare/circl/sign/mldsa/mldsa87"
	cslh "github.com/cloudflare/circl/sign/slhdsa"

	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/slhdsa"
)

// mldsaSide is circl's ML-DSA at one parameter set.
type mldsaSide struct {
	public []byte
	keygen func()
	sign   func(msg []byte) ([]byte, error)
	verify func(msg, sig []byte) bool
}

type mldsaRow struct {
	name   string
	params *mldsa.Parameters
	circl  func(seed *[32]byte) mldsaSide
}

var mldsaRows = []mldsaRow{
	{"mldsa44", mldsa.MLDSA44(), func(seed *[32]byte) mldsaSide {
		pk, sk := c44.NewKeyFromSeed(seed)
		sig := make([]byte, c44.SignatureSize)
		return mldsaSide{
			public: pk.Bytes(),
			keygen: func() { c44.NewKeyFromSeed(seed) },
			sign:   func(m []byte) ([]byte, error) { return sig, c44.SignTo(sk, m, nil, true, sig) },
			verify: func(m, s []byte) bool { return c44.Verify(pk, m, nil, s) },
		}
	}},
	{"mldsa65", mldsa.MLDSA65(), func(seed *[32]byte) mldsaSide {
		pk, sk := c65.NewKeyFromSeed(seed)
		sig := make([]byte, c65.SignatureSize)
		return mldsaSide{
			public: pk.Bytes(),
			keygen: func() { c65.NewKeyFromSeed(seed) },
			sign:   func(m []byte) ([]byte, error) { return sig, c65.SignTo(sk, m, nil, true, sig) },
			verify: func(m, s []byte) bool { return c65.Verify(pk, m, nil, s) },
		}
	}},
	{"mldsa87", mldsa.MLDSA87(), func(seed *[32]byte) mldsaSide {
		pk, sk := c87.NewKeyFromSeed(seed)
		sig := make([]byte, c87.SignatureSize)
		return mldsaSide{
			public: pk.Bytes(),
			keygen: func() { c87.NewKeyFromSeed(seed) },
			sign:   func(m []byte) ([]byte, error) { return sig, c87.SignTo(sk, m, nil, true, sig) },
			verify: func(m, s []byte) bool { return c87.Verify(pk, m, nil, s) },
		}
	}},
}

func TestMLDSA(t *testing.T) {
	var seed [32]byte
	copy(seed[:], data(32))
	msg := data(256)
	for _, r := range mldsaRows {
		mine := must(mldsa.NewPrivateKey(r.params, seed[:]))
		theirs := r.circl(&seed)
		same(t, r.name+" public key", mine.PublicKey().Bytes(), theirs.public)
		sig, err := mine.Sign(nil, msg, nil)
		ok(t, r.name, err)
		if !theirs.verify(msg, sig) {
			t.Fatalf("%s: circl rejects our signature", r.name)
		}
		sig, err = theirs.sign(msg)
		ok(t, r.name, err)
		ok(t, r.name+" verify theirs", mldsa.Verify(mine.PublicKey(), msg, sig, nil))
	}
}

// Both sign hedged, the default of FIPS 204. Signing takes a random number of
// rounds, so its rows need more repetitions than the others.
func BenchmarkMLDSA(b *testing.B) {
	var seed [32]byte
	copy(seed[:], data(32))
	msg := data(256)
	for _, r := range mldsaRows {
		mine := must(mldsa.NewPrivateKey(r.params, seed[:]))
		theirs := r.circl(&seed)
		pub := mine.PublicKey()
		sig := must(mine.Sign(nil, msg, nil))
		versus(b, r.name+"-newkey", 0,
			side{ours, func() error { _, err := mldsa.NewPrivateKey(r.params, seed[:]); return err }},
			side{"circl", func() error { theirs.keygen(); return nil }},
		)
		versus(b, r.name+"-sign", 0,
			side{ours, func() error { _, err := mine.Sign(nil, msg, nil); return err }},
			side{"circl", func() error { _, err := theirs.sign(msg); return err }},
		)
		versus(b, r.name+"-verify", 0,
			side{ours, func() error { return mldsa.Verify(pub, msg, sig, nil) }},
			side{"circl", func() error { return accepted(theirs.verify(msg, sig)) }},
		)
	}
}

var slhRows = []struct {
	set   slhdsa.ParameterSet
	circl cslh.ID
}{
	{slhdsa.SHA2_128f, cslh.SHA2_128f},
	{slhdsa.SHAKE_128f, cslh.SHAKE_128f},
	{slhdsa.SHA2_128s, cslh.SHA2_128s},
	{slhdsa.SHA2_256f, cslh.SHA2_256f},
}

func slhKeys(set slhdsa.ParameterSet, id cslh.ID) (*slhdsa.PrivateKey, *cslh.PrivateKey, *cslh.PublicKey) {
	mine := must(slhdsa.NewPrivateKey(set, data(set.SeedSize())))
	theirs := &cslh.PrivateKey{ID: id}
	check(theirs.UnmarshalBinary(mine.Bytes()))
	pub := theirs.PublicKey()
	return mine, theirs, &pub
}

func TestSLHDSA(t *testing.T) {
	msg := data(256)
	for _, r := range slhRows {
		mine, theirs, pub := slhKeys(r.set, r.circl)
		same(t, "public key", mine.PublicKey().Bytes(), must(pub.MarshalBinary()))
		sig, err := mine.Sign(nil, msg, nil)
		ok(t, r.set.String(), err)
		if !cslh.Verify(pub, cslh.NewMessage(msg), sig, nil) {
			t.Fatalf("%v: circl rejects our signature", r.set)
		}
		sig, err = cslh.SignRandomized(theirs, rand.Reader, cslh.NewMessage(msg), nil)
		ok(t, r.set.String(), err)
		ok(t, r.set.String(), slhdsa.Verify(mine.PublicKey(), msg, sig, nil))
	}
}

// Both sign hedged, the default of FIPS 205.
func BenchmarkSLHDSA(b *testing.B) {
	msg := data(256)
	for _, r := range slhRows {
		mine, theirs, pub := slhKeys(r.set, r.circl)
		sig := must(mine.Sign(nil, msg, nil))
		versus(b, r.set.String()+"-sign", 0,
			side{ours, func() error { _, err := mine.Sign(nil, msg, nil); return err }},
			side{"circl", func() error {
				_, err := cslh.SignRandomized(theirs, rand.Reader, cslh.NewMessage(msg), nil)
				return err
			}},
		)
		versus(b, r.set.String()+"-verify", 0,
			side{ours, func() error { return slhdsa.Verify(mine.PublicKey(), msg, sig, nil) }},
			side{"circl", func() error { return accepted(cslh.Verify(pub, cslh.NewMessage(msg), sig, nil)) }},
		)
	}
}

func TestMLKEM512(t *testing.T) {
	seed := data(64)
	mine := must(mlkem.NewDecapsulationKey(mlkem.MLKEM512(), seed))
	pk, sk := mlkem512.NewKeyFromSeed(seed)
	encoded := make([]byte, mlkem512.PublicKeySize)
	pk.Pack(encoded)
	same(t, "encapsulation key", mine.EncapsulationKey().Bytes(), encoded)

	shared, ct := mine.EncapsulationKey().Encapsulate()
	got := make([]byte, mlkem512.SharedKeySize)
	sk.DecapsulateTo(got, ct)
	same(t, "our ciphertext", got, shared)

	ct = make([]byte, mlkem512.CiphertextSize)
	pk.EncapsulateTo(ct, got, data(32))
	shared, err := mine.Decapsulate(ct)
	ok(t, "decapsulate", err)
	same(t, "their ciphertext", shared, got)
}

func BenchmarkMLKEM512(b *testing.B) {
	seed := data(64)
	mine := must(mlkem.NewDecapsulationKey(mlkem.MLKEM512(), seed))
	ek := mine.EncapsulationKey()
	pk, sk := mlkem512.NewKeyFromSeed(seed)
	_, ct := ek.Encapsulate()
	versus(b, "newkey", 0,
		side{ours, func() error { _, err := mlkem.NewDecapsulationKey(mlkem.MLKEM512(), seed); return err }},
		side{"circl", func() error { mlkem512.NewKeyFromSeed(seed); return nil }},
	)
	// Both draw their randomness from crypto/rand and return new slices.
	versus(b, "encapsulate", 0,
		side{ours, func() error { ek.Encapsulate(); return nil }},
		side{"circl", func() error {
			ct, ss := make([]byte, mlkem512.CiphertextSize), make([]byte, mlkem512.SharedKeySize)
			pk.EncapsulateTo(ct, ss, nil)
			return nil
		}},
	)
	versus(b, "decapsulate", 0,
		side{ours, func() error { _, err := mine.Decapsulate(ct); return err }},
		side{"circl", func() error { ss := make([]byte, mlkem512.SharedKeySize); sk.DecapsulateTo(ss, ct); return nil }},
	)
}
