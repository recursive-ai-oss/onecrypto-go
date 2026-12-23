package ed448

import (
	"bytes"
	"sync"
	"testing"
)

func forget() {
	for i := range recent {
		recent[i].Store(nil)
	}
}

// Whatever public key is stored in a private key, and whatever is remembered,
// the signature is the one made with the public key of the seed.
func TestSignWithStoredPublicKey(t *testing.T) {
	key := func(b byte) PrivateKey { return NewKeyFromSeed(bytes.Repeat([]byte{b}, SeedSize)) }
	a, other := key(1), key(2)
	message := []byte("message")
	forget()
	want := Sign(a, message)
	if !Verify(PublicKey(a[SeedSize:]), message, want) {
		t.Fatal("does not verify")
	}
	wrong := func(pub []byte) PrivateKey { return append(bytes.Clone(a[:SeedSize]), pub...) }
	flipped := bytes.Clone(a[SeedSize:])
	flipped[56] ^= 0x80
	claims := [][]byte{a[SeedSize:], other[SeedSize:], flipped, make([]byte, PublicKeySize)}
	for _, claimed := range claims {
		for _, state := range []func(){forget, func() { key(1) }, func() { key(2) }} {
			state()
			for range 2 {
				if got := Sign(wrong(claimed), message); !bytes.Equal(got, want) {
					t.Fatalf("stored public key %x changed the signature", claimed)
				}
			}
		}
	}
}

func TestRecall(t *testing.T) {
	seed := bytes.Repeat([]byte{3}, SeedSize)
	pub := publicKey(seed)
	_, _, _, tag := expand(seed)
	if !bytes.Equal(recall(pub, tag), pub) {
		t.Fatal("not remembered")
	}
	tag[0] ^= 1
	if recall(pub, tag) != nil {
		t.Fatal("recalled for another seed")
	}
}

// More keys than there are places, signing at once.
func TestSignManyKeys(t *testing.T) {
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := NewKeyFromSeed(bytes.Repeat([]byte{byte(i)}, SeedSize))
			for range 2 {
				if !Verify(PublicKey(key[SeedSize:]), nil, Sign(key, nil)) {
					t.Error("does not verify")
				}
			}
		}()
	}
	wg.Wait()
}
