// Package mlkemcore implements ML-KEM (FIPS 203) for all three parameter sets.
//
// It serves what crypto/mlkem does not offer: ML-KEM-512, keys in the expanded
// decapsulation key encoding, and encapsulation with a given message.
package mlkemcore

import (
	"bytes"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
)

// Params are the parameters of one set (FIPS 203 table 2).
type Params struct {
	K, Eta1, Du, Dv int
}

// The parameter sets. eta2 is 2 in all of them.
var (
	P512  = Params{K: 2, Eta1: 3, Du: 10, Dv: 4}
	P768  = Params{K: 3, Eta1: 2, Du: 10, Dv: 4}
	P1024 = Params{K: 4, Eta1: 2, Du: 11, Dv: 5}
)

const (
	eta2 = 2
	// SeedSize is the size of d || z.
	SeedSize = 64
)

// Sizes of the encodings, in bytes.
func (p Params) EncapsulationKeySize() int { return 384*p.K + 32 }
func (p Params) DecapsulationKeySize() int { return 768*p.K + 96 }
func (p Params) CiphertextSize() int       { return 32 * (p.Du*p.K + p.Dv) }

// PublicKey is a checked encapsulation key with its matrix expanded. It is not
// modified after construction.
type PublicKey struct {
	p   Params
	enc []byte
	h   [32]byte
	t   []poly
	a   []poly // the matrix A, row by row
}

// PrivateKey is a decapsulation key.
type PrivateKey struct {
	pub PublicKey
	s   []poly
	z   [32]byte
}

// ParsePublicKey checks and reads an encapsulation key: its length and, as
// FIPS 203 section 7.2 requires, that every coefficient is below q. It reports
// false if either check fails.
func ParsePublicKey(p Params, enc []byte) (*PublicKey, bool) {
	if len(enc) != p.EncapsulationKeySize() {
		return nil, false
	}
	pk := &PublicKey{p: p, enc: bytes.Clone(enc), h: sha3.Sum256(enc), t: make([]poly, p.K)}
	ok := true
	for i := range pk.t {
		unpack(&pk.t[i], enc[384*i:], 12)
		for _, v := range pk.t[i] {
			ok = ok && v < q // the key is public
		}
	}
	if !ok {
		return nil, false
	}
	pk.a = expandMatrix(p.K, enc[384*p.K:])
	return pk, true
}

// Bytes returns the encoding of the key.
func (pk *PublicKey) Bytes() []byte { return bytes.Clone(pk.enc) }

// Params returns the parameter set of the key.
func (pk *PublicKey) Params() Params { return pk.p }

// NewPrivateKey is ML-KEM.KeyGen_internal (Algorithm 16) on the seed d || z,
// which must be SeedSize bytes long.
func NewPrivateKey(p Params, seed []byte) *PrivateKey {
	k := p.K
	g := sha3.Sum512(append(seed[:32:32], byte(k)))
	rho, sigma := g[:32], g[32:]

	sk := &PrivateKey{s: make([]poly, k)}
	copy(sk.z[:], seed[32:])
	pk := &sk.pub
	pk.p, pk.t, pk.a = p, make([]poly, k), expandMatrix(k, rho)

	var count byte
	for i := range sk.s {
		samplePoly(&sk.s[i], sigma, count, p.Eta1)
		sk.s[i].ntt()
		count++
	}
	enc := make([]byte, 0, p.EncapsulationKeySize())
	for i := range pk.t {
		var e poly
		samplePoly(&e, sigma, count, p.Eta1)
		count++
		e.ntt()
		var sum wide
		for j := range k {
			sum.mulAdd(&pk.a[i*k+j], &sk.s[j])
		}
		sum.reduce(&pk.t[i])
		pk.t[i].add(&e)
		enc = pack(enc, &pk.t[i], 12)
	}
	pk.enc = append(enc, rho...)
	pk.h = sha3.Sum256(pk.enc)
	return sk
}

// ParsePrivateKey reads the expanded decapsulation key dk_PKE || ek || H(ek) ||
// z. It checks the length and the hash (FIPS 203 section 7.3), and that the
// encapsulation key inside passes its own check. It reports false if a check
// fails. That s matches ek cannot be checked without the seed.
func ParsePrivateKey(p Params, dk []byte) (*PrivateKey, bool) {
	if len(dk) != p.DecapsulationKeySize() {
		return nil, false
	}
	k := p.K
	ek := dk[384*k : 768*k+32]
	pk, ok := ParsePublicKey(p, ek)
	if !ok || subtle.ConstantTimeCompare(pk.h[:], dk[768*k+32:768*k+64]) != 1 {
		return nil, false
	}
	sk := &PrivateKey{pub: *pk, s: make([]poly, k)}
	for i := range sk.s {
		decode12(&sk.s[i], dk[384*i:])
	}
	copy(sk.z[:], dk[768*k+64:])
	return sk, true
}

// PublicKey returns the encapsulation key.
func (sk *PrivateKey) PublicKey() *PublicKey { return &sk.pub }

// Bytes returns the expanded decapsulation key encoding.
func (sk *PrivateKey) Bytes() []byte {
	out := make([]byte, 0, sk.pub.p.DecapsulationKeySize())
	for i := range sk.s {
		out = pack(out, &sk.s[i], 12)
	}
	out = append(out, sk.pub.enc...)
	out = append(out, sk.pub.h[:]...)
	return append(out, sk.z[:]...)
}

// Encapsulate is ML-KEM.Encaps_internal (Algorithm 17) with the 32-byte message
// m, which must be fresh random bytes outside tests.
func (pk *PublicKey) Encapsulate(m []byte) (sharedKey, ciphertext []byte) {
	g := sha3.Sum512(append(m[:32:32], pk.h[:]...))
	return bytes.Clone(g[:32]), pk.encrypt(m, g[32:])
}

// Decapsulate is ML-KEM.Decaps_internal (Algorithm 18). A ciphertext of the
// right length that was not made for this key yields the implicit rejection
// secret, in the same time as a good one. It reports false only for a wrong
// length.
func (sk *PrivateKey) Decapsulate(c []byte) ([]byte, bool) {
	p := sk.pub.p
	if len(c) != p.CiphertextSize() {
		return nil, false
	}
	m := sk.decrypt(c)
	g := sha3.Sum512(append(m, sk.pub.h[:]...))

	j := sha3.NewSHAKE256()
	j.Write(sk.z[:])
	j.Write(c)
	out := make([]byte, 32)
	j.Read(out)

	again := sk.pub.encrypt(m[:32], g[32:])
	subtle.ConstantTimeCopy(subtle.ConstantTimeCompare(c, again), out, g[:32])
	return out, true
}

// encrypt is K-PKE.Encrypt (Algorithm 14).
func (pk *PublicKey) encrypt(m, r []byte) []byte {
	p, k := pk.p, pk.p.K
	var ys [4]poly
	y := ys[:k]
	var count byte
	for i := range y {
		samplePoly(&y[i], r, count, p.Eta1)
		y[i].ntt()
		count++
	}
	c := make([]byte, 0, p.CiphertextSize())
	for i := range k {
		var sum wide
		for j := range k {
			sum.mulAdd(&pk.a[j*k+i], &y[j]) // the transpose of A
		}
		var u poly
		sum.reduce(&u)
		u.inverseNTT()
		var e poly
		samplePoly(&e, r, count, eta2)
		count++
		u.add(&e)
		for x := range u {
			u[x] = compress(u[x], uint(p.Du))
		}
		c = pack(c, &u, uint(p.Du))
	}
	var sum wide
	for i := range k {
		sum.mulAdd(&pk.t[i], &y[i])
	}
	var v poly
	sum.reduce(&v)
	v.inverseNTT()
	var e poly
	samplePoly(&e, r, count, eta2)
	v.add(&e)
	var mu poly
	unpack(&mu, m, 1)
	for x := range v {
		v[x] = compress(add(v[x], decompress(mu[x], 1)), uint(p.Dv))
	}
	return pack(c, &v, uint(p.Dv))
}

// decrypt is K-PKE.Decrypt (Algorithm 15).
func (sk *PrivateKey) decrypt(c []byte) []byte {
	p := sk.pub.p
	var w, v poly
	var sum wide
	for i := range p.K {
		var u poly
		unpack(&u, c[32*p.Du*i:], uint(p.Du))
		for x := range u {
			u[x] = decompress(u[x], uint(p.Du))
		}
		u.ntt()
		sum.mulAdd(&sk.s[i], &u)
	}
	sum.reduce(&v)
	v.inverseNTT()
	unpack(&w, c[32*p.Du*p.K:], uint(p.Dv))
	for x := range w {
		w[x] = compress(sub(decompress(w[x], uint(p.Dv)), v[x]), 1)
	}
	// Capacity for the hash that Decapsulate appends.
	return pack(make([]byte, 0, 64), &w, 1)
}

// expandMatrix samples A from rho: A[i][j] = SampleNTT(rho || j || i).
func expandMatrix(k int, rho []byte) []poly {
	a := make([]poly, k*k)
	for i := range k {
		for j := range k {
			sampleNTT(&a[i*k+j], rho, byte(j), byte(i))
		}
	}
	return a
}

// sampleNTT is Algorithm 7. Its input and output are public.
func sampleNTT(p *poly, rho []byte, j, i byte) {
	x := sha3.NewSHAKE128()
	x.Write(rho)
	x.Write([]byte{j, i})
	var block [168]byte
	for have := 0; have < n; {
		x.Read(block[:])
		for b := 0; b < len(block) && have < n; b += 3 {
			d1 := uint16(block[b]) | uint16(block[b+1]&0x0f)<<8
			d2 := uint16(block[b+1]>>4) | uint16(block[b+2])<<4
			if d1 < q {
				p[have] = d1
				have++
			}
			if d2 < q && have < n {
				p[have] = d2
				have++
			}
		}
	}
}

// samplePoly is SamplePolyCBD_eta (Algorithm 8) on PRF_eta(s, b). It adds the
// eta bits of each half of a coefficient's 2*eta bits side by side in one word.
func samplePoly(p *poly, s []byte, b byte, eta int) {
	x := sha3.NewSHAKE256()
	x.Write(s)
	x.Write([]byte{b})
	var buf [64 * 3]byte
	x.Read(buf[:64*eta])
	cbd(p, &buf, eta)
}

// cbd maps the first 64*eta bytes of buf to coefficients. eta is 2 or 3.
func cbd(p *poly, buf *[64 * 3]byte, eta int) {
	if eta == 2 {
		for i := range n / 8 {
			t := binary.LittleEndian.Uint32(buf[4*i:])
			sums := t&0x55555555 + t>>1&0x55555555
			c := (*[8]uint16)(p[8*i:])
			for j := range c {
				c[j] = sub(uint16(sums>>(4*j)&3), uint16(sums>>(4*j+2)&3))
			}
		}
		return
	}
	for i := range n / 4 {
		b := (*[3]byte)(buf[3*i:])
		t := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16
		sums := t&0x249249 + t>>1&0x249249 + t>>2&0x249249
		c := (*[4]uint16)(p[4*i:])
		for j := range c {
			c[j] = sub(uint16(sums>>(6*j)&7), uint16(sums>>(6*j+3)&7))
		}
	}
}
