package slhdsa

import (
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
)

// params is a row of FIPS 205 Table 2. w is 16 for every set, so a WOTS+
// signature has 2n+3 chains.
type params struct {
	name                 string
	n, h, d, hp, a, k, m int
	shake                bool
}

func (p *params) chains() int  { return 2*p.n + 3 }
func (p *params) sigSize() int { return p.n * (1 + p.k*(1+p.a) + p.h + p.d*p.chains()) }

// The address types of FIPS 205 section 4.2.
const (
	wotsHash = iota
	wotsPK
	treeNode
	forsTree
	forsRoots
	wotsPRF
	forsPRF
)

// address is the 32-byte ADRS of FIPS 205 section 4.2. It is a value, so a
// copy is an assignment.
type address [32]byte

func (a *address) setLayer(l int)   { binary.BigEndian.PutUint32(a[0:], uint32(l)) }
func (a *address) setTree(t uint64) { binary.BigEndian.PutUint64(a[8:], t) }
func (a *address) setType(t int) {
	binary.BigEndian.PutUint32(a[16:], uint32(t))
	clear(a[20:])
}
func (a *address) setKeyPair(i uint32) { binary.BigEndian.PutUint32(a[20:], i) }
func (a *address) keyPair() uint32     { return binary.BigEndian.Uint32(a[20:]) }
func (a *address) setChain(i int)      { binary.BigEndian.PutUint32(a[24:], uint32(i)) }
func (a *address) setHeight(i int)     { binary.BigEndian.PutUint32(a[24:], uint32(i)) }
func (a *address) setHash(i int)       { binary.BigEndian.PutUint32(a[28:], uint32(i)) }
func (a *address) setIndex(i uint32)   { binary.BigEndian.PutUint32(a[28:], i) }

// hasher evaluates the functions of FIPS 205 section 11 under one public
// seed. It is not safe for concurrent use.
type hasher struct {
	p              *params
	pkSeed, skSeed []byte
	xof            *sha3.SHAKE
	buf            []byte
}

func newHasher(p *params, pkSeed, skSeed []byte) *hasher {
	h := &hasher{p: p, pkSeed: pkSeed, skSeed: skSeed}
	if p.shake {
		h.xof = sha3.NewSHAKE256()
	}
	return h
}

// t writes to out the n bytes of F, H, T_l or PRF for the input m, which may
// overlap out. All four hash PK.seed, the address and m. With SHA-2 above
// security category 1, the inputs longer than n bytes (H and T_l) use SHA-512
// and the others SHA-256.
func (h *hasher) t(out []byte, adrs *address, m []byte) {
	n := h.p.n
	b := append(h.buf[:0], h.pkSeed...)
	if h.p.shake {
		b = append(append(b, adrs[:]...), m...)
		h.buf = b
		h.xof.Reset()
		h.xof.Write(b)
		h.xof.Read(out[:n])
		return
	}
	wide := n > 16 && len(m) > n
	block := sha256.BlockSize
	if wide {
		block = sha512.BlockSize
	}
	var zero [sha512.BlockSize]byte
	b = append(b, zero[:block-n]...)
	// The compressed address of section 11.2.
	b = append(b, adrs[3])
	b = append(b, adrs[8:16]...)
	b = append(b, adrs[19])
	b = append(b, adrs[20:]...)
	b = append(b, m...)
	h.buf = b
	if wide {
		sum := sha512.Sum512(b)
		copy(out[:n], sum[:])
		return
	}
	sum := sha256.Sum256(b)
	copy(out[:n], sum[:])
}

// chain is Algorithm 5, applied to x in place.
func (h *hasher) chain(x []byte, start, steps int, adrs *address) {
	for j := start; j < start+steps; j++ {
		adrs.setHash(j)
		h.t(x, adrs, x)
	}
}

// wotsSecret writes the secret start of chain i of the key pair of adrs.
func (h *hasher) wotsSecret(out []byte, i int, adrs *address) {
	sk := *adrs
	sk.setType(wotsPRF)
	sk.setKeyPair(adrs.keyPair())
	sk.setChain(i)
	h.t(out, &sk, h.skSeed)
}

// wotsCompress hashes the chain ends into the public key.
func (h *hasher) wotsCompress(out, ends []byte, adrs *address) {
	pk := *adrs
	pk.setType(wotsPK)
	pk.setKeyPair(adrs.keyPair())
	h.t(out, &pk, ends)
}

// wotsPKGen is Algorithm 6.
func (h *hasher) wotsPKGen(out []byte, adrs *address) {
	n := h.p.n
	ends := make([]byte, h.p.chains()*n)
	for i := range h.p.chains() {
		x := ends[i*n : (i+1)*n]
		h.wotsSecret(x, i, adrs)
		adrs.setChain(i)
		h.chain(x, 0, 15, adrs)
	}
	h.wotsCompress(out, ends, adrs)
}

// wotsDigits splits an n-byte message into base-16 digits and appends the
// checksum digits (Algorithm 7, lines 1 to 7).
func wotsDigits(m []byte) []int {
	d := make([]int, 0, 2*len(m)+3)
	sum := 0
	for _, b := range m {
		d = append(d, int(b>>4), int(b&15))
		sum += 30 - int(b>>4) - int(b&15)
	}
	return append(d, sum>>8&15, sum>>4&15, sum&15)
}

// wotsSign is Algorithm 7. It appends the signature to sig.
func (h *hasher) wotsSign(sig, m []byte, adrs *address) []byte {
	x := make([]byte, h.p.n)
	for i, digit := range wotsDigits(m) {
		h.wotsSecret(x, i, adrs)
		adrs.setChain(i)
		h.chain(x, 0, digit, adrs)
		sig = append(sig, x...)
	}
	return sig
}

// wotsPKFromSig is Algorithm 8.
func (h *hasher) wotsPKFromSig(out, sig, m []byte, adrs *address) {
	n := h.p.n
	ends := make([]byte, len(sig))
	copy(ends, sig)
	for i, digit := range wotsDigits(m) {
		adrs.setChain(i)
		h.chain(ends[i*n:(i+1)*n], digit, 15-digit, adrs)
	}
	h.wotsCompress(out, ends, adrs)
}

// xmssNode is Algorithm 9. The recursion is at most hp (9) deep.
func (h *hasher) xmssNode(out []byte, i uint32, z int, adrs *address) {
	if z == 0 {
		adrs.setType(wotsHash)
		adrs.setKeyPair(i)
		h.wotsPKGen(out, adrs)
		return
	}
	n := h.p.n
	pair := make([]byte, 2*n)
	h.xmssNode(pair[:n], 2*i, z-1, adrs)
	h.xmssNode(pair[n:], 2*i+1, z-1, adrs)
	adrs.setType(treeNode)
	adrs.setHeight(z)
	adrs.setIndex(i)
	h.t(out, adrs, pair)
}

// xmssSign is Algorithm 10. It appends the signature to sig.
func (h *hasher) xmssSign(sig, m []byte, idx uint32, adrs *address) []byte {
	auth := make([]byte, h.p.hp*h.p.n)
	for j := range h.p.hp {
		h.xmssNode(auth[j*h.p.n:], (idx>>j)^1, j, adrs)
	}
	adrs.setType(wotsHash)
	adrs.setKeyPair(idx)
	sig = h.wotsSign(sig, m, adrs)
	return append(sig, auth...)
}

// climb hashes a leaf up its authentication path. index is the leaf's number
// among all leaves at its height.
func (h *hasher) climb(node, path []byte, index uint32, adrs *address) {
	n := h.p.n
	pair := make([]byte, 2*n)
	for j := 0; j*n < len(path); j++ {
		sibling := path[j*n : (j+1)*n]
		if index&1 == 0 {
			copy(pair, node[:n])
			copy(pair[n:], sibling)
		} else {
			copy(pair, sibling)
			copy(pair[n:], node[:n])
		}
		index >>= 1
		adrs.setHeight(j + 1)
		adrs.setIndex(index)
		h.t(node, adrs, pair)
	}
}

// xmssPKFromSig is Algorithm 11. node receives the root.
func (h *hasher) xmssPKFromSig(node []byte, idx uint32, sig, m []byte, adrs *address) {
	wots := h.p.chains() * h.p.n
	adrs.setType(wotsHash)
	adrs.setKeyPair(idx)
	h.wotsPKFromSig(node, sig[:wots], m, adrs)
	adrs.setType(treeNode)
	h.climb(node, sig[wots:], idx, adrs)
}

// htSign is Algorithm 12. It appends the signature to sig.
func (h *hasher) htSign(sig, m []byte, tree uint64, leaf uint32) []byte {
	root := make([]byte, h.p.n)
	copy(root, m)
	for j := range h.p.d {
		if j > 0 {
			leaf = uint32(tree & (1<<h.p.hp - 1))
			tree >>= h.p.hp
		}
		var adrs address
		adrs.setLayer(j)
		adrs.setTree(tree)
		start := len(sig)
		sig = h.xmssSign(sig, root, leaf, &adrs)
		if j < h.p.d-1 {
			h.xmssPKFromSig(root, leaf, sig[start:], root, &adrs)
		}
	}
	return sig
}

// htVerify is Algorithm 13.
func (h *hasher) htVerify(m, sig []byte, tree uint64, leaf uint32) []byte {
	node := make([]byte, h.p.n)
	copy(node, m)
	size := (h.p.chains() + h.p.hp) * h.p.n
	for j := range h.p.d {
		if j > 0 {
			leaf = uint32(tree & (1<<h.p.hp - 1))
			tree >>= h.p.hp
		}
		var adrs address
		adrs.setLayer(j)
		adrs.setTree(tree)
		h.xmssPKFromSig(node, leaf, sig[j*size:(j+1)*size], node, &adrs)
	}
	return node
}

// forsSecret is Algorithm 14.
func (h *hasher) forsSecret(out []byte, idx uint32, adrs *address) {
	sk := *adrs
	sk.setType(forsPRF)
	sk.setKeyPair(adrs.keyPair())
	sk.setIndex(idx)
	h.t(out, &sk, h.skSeed)
}

// forsNode is Algorithm 15. The recursion is at most a (14) deep.
func (h *hasher) forsNode(out []byte, i uint32, z int, adrs *address) {
	n := h.p.n
	if z == 0 {
		h.forsSecret(out, i, adrs)
		adrs.setHeight(0)
		adrs.setIndex(i)
		h.t(out, adrs, out[:n])
		return
	}
	pair := make([]byte, 2*n)
	h.forsNode(pair[:n], 2*i, z-1, adrs)
	h.forsNode(pair[n:], 2*i+1, z-1, adrs)
	adrs.setHeight(z)
	adrs.setIndex(i)
	h.t(out, adrs, pair)
}

// forsIndices splits md into k numbers of a bits, most significant first
// (base_2b, Algorithm 4).
func (h *hasher) forsIndices(md []byte) []uint32 {
	out := make([]uint32, h.p.k)
	var acc uint32
	bits, in := 0, 0
	for i := range out {
		for bits < h.p.a {
			acc = acc<<8 | uint32(md[in])
			in++
			bits += 8
		}
		bits -= h.p.a
		out[i] = acc >> bits & (1<<h.p.a - 1)
	}
	return out
}

// forsSign is Algorithm 16. It appends the signature to sig.
func (h *hasher) forsSign(sig, md []byte, adrs *address) []byte {
	node := make([]byte, h.p.n)
	for i, index := range h.forsIndices(md) {
		h.forsSecret(node, uint32(i)<<h.p.a+index, adrs)
		sig = append(sig, node...)
		for j := range h.p.a {
			s := (index >> j) ^ 1
			h.forsNode(node, uint32(i)<<(h.p.a-j)+s, j, adrs)
			sig = append(sig, node...)
		}
	}
	return sig
}

// forsPKFromSig is Algorithm 17.
func (h *hasher) forsPKFromSig(sig, md []byte, adrs *address) []byte {
	n := h.p.n
	roots := make([]byte, h.p.k*n)
	size := (h.p.a + 1) * n
	for i, index := range h.forsIndices(md) {
		part := sig[i*size : (i+1)*size]
		idx := uint32(i)<<h.p.a + index
		node := roots[i*n : (i+1)*n]
		adrs.setHeight(0)
		adrs.setIndex(idx)
		h.t(node, adrs, part[:n])
		h.climb(node, part[n:], idx, adrs)
	}
	pk := *adrs
	pk.setType(forsRoots)
	pk.setKeyPair(adrs.keyPair())
	out := make([]byte, n)
	h.t(out, &pk, roots)
	return out
}

// root computes PK.root, the root of the top tree (Algorithm 18).
func (h *hasher) root() []byte {
	var adrs address
	adrs.setLayer(h.p.d - 1)
	out := make([]byte, h.p.n)
	h.xmssNode(out, 0, h.p.hp, &adrs)
	return out
}
