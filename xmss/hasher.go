package xmss

import (
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"encoding"
	"hash"
)

// maxN is the largest hash length of the parameter sets, which is also the
// largest padding length.
const maxN = 64

// hasher computes the hash trees under one public seed. A verification or a
// key makes thousands of calls on short inputs of fixed layout, so the inputs
// are built once in fixed buffers, where only the parts that change are
// rewritten, and nothing is allocated per call. It is not safe for concurrent
// use.
type hasher struct {
	p *params

	// The inputs toByte(domain, pad) || key || M of F, H and PRF.
	fIn   [3 * maxN]byte
	hIn   [4 * maxN]byte
	prfIn [2*maxN + 32]byte

	// PRF's first two parts are the same in every call. Where they fill a whole
	// block of SHA-2, that block is compressed once: sha then resumes from
	// state.
	sha   hash.Hash
	state []byte

	shake *sha3.SHAKE
	out   [maxN]byte

	// ends holds the chain ends of one one-time key, which the L-tree then
	// compresses in place.
	ends []byte
}

func newHasher(p *params, seed []byte) *hasher {
	h := &hasher{p: p, ends: make([]byte, p.chains()*p.n)}
	h.hIn[p.pad-1] = domainH
	h.prfIn[p.pad-1] = domainPRF
	copy(h.prfIn[p.pad:], seed)
	switch p.family {
	case sha2With256, sha2With192:
		h.sha = sha256.New()
	case sha2With512:
		h.sha = sha512.New()
	case shake128:
		h.shake = sha3.NewSHAKE128()
	default:
		h.shake = sha3.NewSHAKE256()
	}
	if h.sha != nil && p.pad+p.n == h.sha.BlockSize() {
		h.sha.Write(h.prfIn[:p.pad+p.n])
		// The hashes of the standard library marshal their state. Should one
		// ever refuse, every call hashes its whole input.
		if m, ok := h.sha.(encoding.BinaryMarshaler); ok {
			h.state, _ = m.MarshalBinary()
		}
	}
	return h
}

// sum writes the family's hash of in, n bytes long, to dst.
func (h *hasher) sum(dst, in []byte) {
	switch h.p.family {
	case sha2With256, sha2With192:
		sum := sha256.Sum256(in)
		copy(dst[:h.p.n], sum[:])
	case sha2With512:
		sum := sha512.Sum512(in)
		copy(dst[:h.p.n], sum[:])
	default:
		h.shake.Reset()
		h.shake.Write(in)
		h.shake.Read(h.out[:h.p.n])
		copy(dst[:h.p.n], h.out[:])
	}
}

// prf sets keyAndMask of the address to mask and writes its hash under the
// public seed to dst.
func (h *hasher) prf(dst []byte, a *address, mask uint32) {
	a.set(7, mask)
	prefix := h.p.pad + h.p.n
	in := h.prfIn[:prefix+len(a)]
	copy(in[prefix:], a[:])
	if h.state != nil {
		if u, ok := h.sha.(encoding.BinaryUnmarshaler); ok && u.UnmarshalBinary(h.state) == nil {
			h.sha.Write(in[prefix:])
			copy(dst[:h.p.n], h.sha.Sum(h.out[:0]))
			return
		}
	}
	h.sum(dst, in)
}

// chain is Algorithm 2 from step start to step stop: it writes to dst the
// value reached from x, which is not changed unless it is dst. The number of
// steps is public: it comes from the digits of a message hash or is fixed.
func (h *hasher) chain(dst, x []byte, start, stop int, a *address) {
	n, pad := h.p.n, h.p.pad
	dst = dst[:n]
	copy(dst, x)
	in := h.fIn[:pad+2*n] // domainF is zero, like the padding.
	key, masked := in[pad:pad+n], in[pad+n:]
	for j := start; j < stop; j++ {
		a.set(6, uint32(j))
		h.prf(key, a, 0)
		h.prf(masked, a, 1)
		subtle.XORBytes(masked, masked, dst)
		h.sum(dst, in)
	}
}

// randHash is Algorithm 7. dst may be left or right.
func (h *hasher) randHash(dst, left, right []byte, a *address) {
	n, pad := h.p.n, h.p.pad
	in := h.hIn[:pad+3*n]
	key, l, r := in[pad:pad+n], in[pad+n:pad+2*n], in[pad+2*n:]
	h.prf(key, a, 0)
	h.prf(l, a, 1)
	h.prf(r, a, 2)
	subtle.XORBytes(l, l, left)
	subtle.XORBytes(r, r, right)
	h.sum(dst, in)
}
