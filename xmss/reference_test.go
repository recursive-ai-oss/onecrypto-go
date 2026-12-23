package xmss

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

// The functions ending in Ref are the plain forms of the algorithms, one
// allocation and one whole hash to a call.

func (p *params) keyedRef(seed []byte, a address, mask uint32) []byte {
	a.set(7, mask)
	return p.hash(domainPRF, seed, a[:])
}

func xorRef(a, b []byte) []byte {
	out := bytes.Clone(a)
	for i := range out {
		out[i] ^= b[i]
	}
	return out
}

func (p *params) chainRef(seed, x []byte, start, stop int, a address) []byte {
	for j := start; j < stop; j++ {
		a.set(6, uint32(j))
		key := p.keyedRef(seed, a, 0)
		x = p.hash(domainF, key, xorRef(p.keyedRef(seed, a, 1), x))
	}
	return x
}

func (p *params) randHashRef(seed, left, right []byte, a address) []byte {
	key := p.keyedRef(seed, a, 0)
	return p.hash(domainH, key, xorRef(p.keyedRef(seed, a, 1), left), xorRef(p.keyedRef(seed, a, 2), right))
}

func (p *params) ltreeRef(seed []byte, ends [][]byte, a address) []byte {
	for height := uint32(0); len(ends) > 1; height++ {
		a.set(5, height)
		var next [][]byte
		for i := range len(ends) / 2 {
			a.set(6, uint32(i))
			next = append(next, p.randHashRef(seed, ends[2*i], ends[2*i+1], a))
		}
		if len(ends)%2 == 1 {
			next = append(next, ends[len(ends)-1])
		}
		ends = next
	}
	return ends[0]
}

// Every hash family, with one hasher used for many calls, as a key uses it.
func TestHasherAgainstReference(t *testing.T) {
	random := rand.NewChaCha8([32]byte{1})
	read := func(n int) []byte {
		b := make([]byte, n)
		random.Read(b)
		return b
	}
	for family := range families {
		p, err := paramsOf(uint32(3*family+1), false)
		if err != nil {
			t.Fatal(err)
		}
		n := p.n
		seed := read(n)
		h := newHasher(p, seed)
		if want := family == sha2With256 || family == sha2With512; (h.state != nil) != want {
			t.Errorf("family %d: resumed PRF %v", family, !want)
		}
		dst := make([]byte, n)
		for i := range 40 {
			var a address
			copy(a[:], read(len(a)))
			x, y := read(n), read(n)

			mask := uint32(i % 3)
			h.prf(dst, &address{}, mask)
			if !bytes.Equal(dst, p.keyedRef(seed, address{}, mask)) {
				t.Fatalf("family %d: PRF of the zero address", family)
			}
			copied := a
			h.prf(dst, &copied, mask)
			if !bytes.Equal(dst, p.keyedRef(seed, a, mask)) {
				t.Fatalf("family %d: PRF", family)
			}

			start := i % 16
			stop := start + i%(16-start)
			if i == 0 {
				stop = 15
			}
			want := p.chainRef(seed, x, start, stop, a)
			copied = a
			h.chain(dst, x, start, stop, &copied)
			if !bytes.Equal(dst, want) {
				t.Fatalf("family %d: chain %d to %d", family, start, stop)
			}
			copied = a
			in := bytes.Clone(x)
			h.chain(in, in, start, stop, &copied)
			if !bytes.Equal(in, want) {
				t.Fatalf("family %d: chain in place", family)
			}

			want = p.randHashRef(seed, x, y, a)
			left, right := bytes.Clone(x), bytes.Clone(y)
			for _, out := range [][]byte{dst, left, right} {
				copy(left, x)
				copy(right, y)
				copied = a
				h.randHash(out, left, right, &copied)
				if !bytes.Equal(out, want) {
					t.Fatalf("family %d: RAND_HASH", family)
				}
			}
		}

		// A leaf of a private key: every chain from its secret start.
		k := &signer{p: p, secretSeed: read(n), seed: seed}
		k.initHashing()
		var starts [][]byte
		for i := range p.chains() {
			a := otsChain(1, 2, 3, i)
			start := p.hash(domainKeyGen, k.secretSeed, seed, a[:])
			starts = append(starts, p.chainRef(seed, start, 0, 15, a))
		}
		l := newAddress(1, 2, ltreeAddress)
		l.set(4, 3)
		if !bytes.Equal(k.leaf(1, 2, 3), p.ltreeRef(seed, starts, l)) {
			t.Fatalf("family %d: leaf", family)
		}

		copy(h.ends, read(len(h.ends)))
		var ends [][]byte
		for i := range p.chains() {
			ends = append(ends, bytes.Clone(h.ends[i*n:(i+1)*n]))
		}
		a := newAddress(2, 3, ltreeAddress)
		a.set(4, 5)
		if !bytes.Equal(h.ltree(2, 3, 5), p.ltreeRef(seed, ends, a)) {
			t.Fatalf("family %d: L-tree", family)
		}
	}
}
