// Package mlkembackend chooses which implementation serves each ML-KEM
// parameter set for keys held as seeds and for encapsulation: the standard
// library where it has the set, and this module's own for ML-KEM-512. It is the
// one place to change that choice; callers see only the interfaces here.
package mlkembackend

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"

	"recursiveai.org/go/onecrypto/internal/mlkemcore"
)

// Encapsulator is an encapsulation key.
type Encapsulator interface {
	Encapsulate() (sharedKey, ciphertext []byte)
}

// Decapsulator is a decapsulation key made from a seed.
type Decapsulator interface {
	// Decapsulate fails only for a ciphertext of the wrong length.
	Decapsulate(ciphertext []byte) (sharedKey []byte, ok bool)
}

// NewEncapsulator returns the key with the encoding enc, or false if enc is not
// a valid encapsulation key of the set.
func NewEncapsulator(p mlkemcore.Params, enc []byte) (Encapsulator, bool) {
	switch p {
	case mlkemcore.P768:
		k, err := mlkem.NewEncapsulationKey768(enc)
		return k, err == nil
	case mlkemcore.P1024:
		k, err := mlkem.NewEncapsulationKey1024(enc)
		return k, err == nil
	}
	k, ok := mlkemcore.ParsePublicKey(p, enc)
	if !ok {
		return nil, false
	}
	return ours{k}, true
}

// NewDecapsulator returns the key of the 64-byte seed d || z and its
// encapsulation key, or false if the seed has the wrong length.
func NewDecapsulator(p mlkemcore.Params, seed []byte) (Decapsulator, []byte, bool) {
	if len(seed) != mlkemcore.SeedSize {
		return nil, nil, false
	}
	switch p {
	case mlkemcore.P768:
		k, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, nil, false
		}
		return std{k.Decapsulate}, k.EncapsulationKey().Bytes(), true
	case mlkemcore.P1024:
		k, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, nil, false
		}
		return std{k.Decapsulate}, k.EncapsulationKey().Bytes(), true
	}
	k := mlkemcore.NewPrivateKey(p, bytes.Clone(seed))
	return Expanded{k}, k.PublicKey().Bytes(), true
}

type ours struct{ k *mlkemcore.PublicKey }

func (o ours) Encapsulate() ([]byte, []byte) {
	var m [32]byte
	rand.Read(m[:])
	return o.k.Encapsulate(m[:])
}

type std struct {
	decapsulate func([]byte) ([]byte, error)
}

func (s std) Decapsulate(c []byte) ([]byte, bool) {
	k, err := s.decapsulate(c)
	return k, err == nil
}

// Expanded is the Decapsulator for a key that only this module's code can hold.
type Expanded struct{ Key *mlkemcore.PrivateKey }

// Decapsulate implements Decapsulator.
func (e Expanded) Decapsulate(c []byte) ([]byte, bool) { return e.Key.Decapsulate(c) }
