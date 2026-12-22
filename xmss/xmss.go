// Package xmss implements the stateful hash-based signatures XMSS and XMSS^MT
// of RFC 8391, with the parameter sets of that RFC and of NIST SP 800-208.
//
// Verification is like any other signature scheme. Signing is not: a key holds
// a fixed number of one-time leaves, and using one leaf twice lets an attacker
// forge signatures. A private key therefore signs only through an [lms.Store]
// that durably records each leaf before the signature exists. Read the docs of
// [lms.Store] and [PrivateKey] before using one.
//
// XMSS is a single tree; XMSS^MT stacks several to get more signatures.
package xmss

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"strconv"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// The hash families, in the order of the registry codes.
const (
	sha2With256 = iota
	sha2With512
	shake128
	shake256With512
	sha2With192
	shake256With256
	shake256With192
)

var families = [...]struct{ n, pad int }{
	sha2With256:     {32, 32},
	sha2With512:     {64, 64},
	shake128:        {32, 32},
	shake256With512: {64, 64},
	sha2With192:     {24, 4},
	shake256With256: {32, 32},
	shake256With192: {24, 4},
}

// params is what a parameter set stands for: the hash family and the total
// height h in d layers.
type params struct {
	family, n, pad, h, d int
	oid                  uint32
	mt                   bool
}

var mtShapes = [8][2]int{{20, 2}, {20, 4}, {40, 2}, {40, 4}, {40, 8}, {60, 3}, {60, 6}, {60, 12}}

func paramsOf(oid uint32, mt bool) (*params, error) {
	per := 3
	if mt {
		per = len(mtShapes)
	}
	if oid < 1 || uint64(oid) > uint64(len(families)*per) {
		return nil, errs.New(errs.ErrUnsupported, "xmss: unknown parameter set "+strconv.FormatUint(uint64(oid), 10))
	}
	f, i := int(oid-1)/per, int(oid-1)%per
	p := &params{family: f, n: families[f].n, pad: families[f].pad, oid: oid, mt: mt, d: 1}
	if mt {
		p.h, p.d = mtShapes[i][0], mtShapes[i][1]
	} else {
		p.h = []int{10, 16, 20}[i]
	}
	return p, nil
}

// chains is len of the WOTS+ with w = 16.
func (p *params) chains() int     { return 2*p.n + 3 }
func (p *params) height() int     { return p.h / p.d }
func (p *params) publicSize() int { return 4 + 2*p.n }

// indexSize is the length of the leaf number in a signature.
func (p *params) indexSize() int {
	if p.mt {
		return (p.h + 7) / 8
	}
	return 4
}

// reducedSize is the length of one layer's part of a signature.
func (p *params) reducedSize() int { return (p.chains() + p.height()) * p.n }
func (p *params) sigSize() int     { return p.indexSize() + p.n + p.d*p.reducedSize() }

// The domains of the keyed hash functions (RFC 8391 section 5.1, SP 800-208
// section 5).
const (
	domainF = iota
	domainH
	domainMessage
	domainPRF
	domainKeyGen
)

// hash returns toByte(domain, pad) || key || parts under the family's function.
func (p *params) hash(domain int, key []byte, parts ...[]byte) []byte {
	data := make([]byte, p.pad, p.pad+len(key)+4*p.n+32)
	data[p.pad-1] = byte(domain)
	data = append(data, key...)
	for _, part := range parts {
		data = append(data, part...)
	}
	switch p.family {
	case sha2With256, sha2With192:
		sum := sha256.Sum256(data)
		return bytes.Clone(sum[:p.n])
	case sha2With512:
		sum := sha512.Sum512(data)
		return bytes.Clone(sum[:p.n])
	case shake128:
		return sha3.SumSHAKE128(data, p.n)
	}
	return sha3.SumSHAKE256(data, p.n)
}

// The address types of RFC 8391 section 2.5.
const (
	otsAddress = iota
	ltreeAddress
	treeAddress
)

// address is ADRS. The words 4 to 6 are, by type: key pair, chain and hash;
// L-tree, height and index; or padding, height and index.
type address [32]byte

func newAddress(layer int, tree uint64, kind int) (a address) {
	binary.BigEndian.PutUint32(a[0:], uint32(layer))
	binary.BigEndian.PutUint64(a[4:], tree)
	binary.BigEndian.PutUint32(a[12:], uint32(kind))
	return a
}

func (a *address) set(word int, v uint32) { binary.BigEndian.PutUint32(a[4*word:], v) }

// keyed returns the address with keyAndMask set to mask, hashed under the
// public seed.
func (p *params) keyed(seed []byte, a *address, mask uint32) []byte {
	a.set(7, mask)
	return p.hash(domainPRF, seed, a[:])
}

func xor(dst, src []byte) {
	for i := range dst {
		dst[i] ^= src[i]
	}
}

// chain is Algorithm 2 from step start to step stop. x is not changed.
func (p *params) chain(seed, x []byte, start, stop int, a *address) []byte {
	for j := start; j < stop; j++ {
		a.set(6, uint32(j))
		key := p.keyed(seed, a, 0)
		masked := p.keyed(seed, a, 1)
		xor(masked, x)
		x = p.hash(domainF, key, masked)
	}
	return x
}

// randHash is Algorithm 7.
func (p *params) randHash(seed, left, right []byte, a *address) []byte {
	key := p.keyed(seed, a, 0)
	l, r := p.keyed(seed, a, 1), p.keyed(seed, a, 2)
	xor(l, left)
	xor(r, right)
	return p.hash(domainH, key, l, r)
}

// node combines two nodes of a hash tree into their parent at height, number
// index.
func (p *params) node(seed []byte, layer int, tree uint64, height int, index uint32, left, right []byte) []byte {
	a := newAddress(layer, tree, treeAddress)
	a.set(5, uint32(height-1))
	a.set(6, index)
	return p.randHash(seed, left, right, &a)
}

// ltree is Algorithm 8. It overwrites ends.
func (p *params) ltree(seed []byte, ends [][]byte, layer int, tree uint64, leaf uint32) []byte {
	a := newAddress(layer, tree, ltreeAddress)
	a.set(4, leaf)
	for height := uint32(0); len(ends) > 1; height++ {
		a.set(5, height)
		half := len(ends) / 2
		for i := range half {
			a.set(6, uint32(i))
			ends[i] = p.randHash(seed, ends[2*i], ends[2*i+1], &a)
		}
		if len(ends)%2 == 1 {
			ends[half] = ends[len(ends)-1]
			half++
		}
		ends = ends[:half]
	}
	return ends[0]
}

// digits is the message in base 16 followed by its checksum.
func digits(m []byte) []int {
	d := make([]int, 0, 2*len(m)+3)
	sum := 0
	for _, b := range m {
		d = append(d, int(b>>4), int(b&15))
		sum += 30 - int(b>>4) - int(b&15)
	}
	return append(d, sum>>8&15, sum>>4&15, sum&15)
}

func otsChain(layer int, tree uint64, leaf uint32, i int) address {
	a := newAddress(layer, tree, otsAddress)
	a.set(4, leaf)
	a.set(5, uint32(i))
	return a
}

// rootFromSignature is Algorithm 13: the root of the tree that would have made
// this signature of the n-byte message.
func (p *params) rootFromSignature(seed, sig, message []byte, layer int, tree uint64, leaf uint32) []byte {
	ends := make([][]byte, p.chains())
	for i, d := range digits(message) {
		a := otsChain(layer, tree, leaf, i)
		ends[i] = p.chain(seed, sig[i*p.n:(i+1)*p.n], d, 15, &a)
	}
	node := p.ltree(seed, ends, layer, tree, leaf)
	path := sig[p.chains()*p.n:]
	index := leaf
	for height := 1; height <= p.height(); height++ {
		left, right := node, path[:p.n]
		if index&1 == 1 {
			left, right = right, left
		}
		index >>= 1
		node = p.node(seed, layer, tree, height, index, left, right)
		path = path[p.n:]
	}
	return node
}

// messageHash is H_msg over r || root || toByte(index, n) and the message.
func (p *params) messageHash(r, root []byte, index uint64, message []byte) []byte {
	key := make([]byte, 0, 3*p.n)
	key = append(append(key, r...), root...)
	key = key[:3*p.n]
	binary.BigEndian.PutUint64(key[3*p.n-8:], index)
	return p.hash(domainMessage, key, message)
}

func verify(mt bool, pub, message, signature []byte) error {
	if len(pub) < 4 {
		return errs.New(errs.ErrFormat, "xmss: public key too short")
	}
	p, err := paramsOf(binary.BigEndian.Uint32(pub), mt)
	if err != nil {
		return errs.New(errs.ErrFormat, "xmss: the public key names no known parameter set")
	}
	if len(pub) != p.publicSize() {
		return errs.New(errs.ErrFormat, "xmss: wrong public key length")
	}
	root, seed := pub[4:4+p.n], pub[4+p.n:]
	invalid := errs.New(errs.ErrTampered, "xmss: signature does not verify")
	if len(signature) != p.sigSize() {
		return invalid
	}
	var index uint64
	for _, b := range signature[:p.indexSize()] {
		index = index<<8 | uint64(b)
	}
	if index >= 1<<p.h {
		return invalid
	}
	sig := signature[p.indexSize():]
	node := p.messageHash(sig[:p.n], root, index, message)
	sig = sig[p.n:]
	tree := index
	for layer := range p.d {
		leaf := uint32(tree & (1<<p.height() - 1))
		tree >>= p.height()
		node = p.rootFromSignature(seed, sig[:p.reducedSize()], node, layer, tree, leaf)
		sig = sig[p.reducedSize():]
	}
	if !bytes.Equal(node, root) {
		return invalid
	}
	return nil
}

// PublicKey is an encoded XMSS public key: the parameter set code, the root and
// the public seed.
type PublicKey []byte

// Equal reports whether pub and x are the same key.
func (pub PublicKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(PublicKey)
	return ok && bytes.Equal(pub, o)
}

// MTPublicKey is an encoded XMSS^MT public key. Its codes are separate from
// those of XMSS, so the two types cannot be told apart from the bytes.
type MTPublicKey []byte

// Equal reports whether pub and x are the same key.
func (pub MTPublicKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(MTPublicKey)
	return ok && bytes.Equal(pub, o)
}

// Verify checks an XMSS signature of message. A public key that is malformed or
// names no known parameter set gives onecrypto.ErrFormat; a signature that does not
// match, whatever is wrong with it, gives onecrypto.ErrTampered.
func Verify(pub PublicKey, message, signature []byte) error {
	return verify(false, pub, message, signature)
}

// VerifyMT checks an XMSS^MT signature of message, with errors as for [Verify].
func VerifyMT(pub MTPublicKey, message, signature []byte) error {
	return verify(true, pub, message, signature)
}
