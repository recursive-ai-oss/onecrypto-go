package blowfish

// The key setup of bcrypt, from N. Provos and D. Mazières, "A Future-Adaptable
// Password Scheme" (USENIX 1999), section 3: a state that starts with the
// initial subkeys and is expanded repeatedly with a key and a salt.

// NewState returns a Cipher holding the initial subkeys, without a key.
func NewState() *Cipher { return &Cipher{p: initP, s: initS} }

// words reads 32-bit words from a byte string that repeats without end.
type words struct {
	data []byte
	i    int
}

func (w *words) next() (v uint32) {
	for range 4 {
		v = v<<8 | uint32(w.data[w.i])
		if w.i++; w.i == len(w.data) {
			w.i = 0
		}
	}
	return v
}

// Expand is ExpandKey(state, salt, key) of the paper. key and salt must not be
// empty, except that a nil salt stands for the all-zero salt.
func (c *Cipher) Expand(salt, key []byte) {
	k := words{data: key}
	for i := range c.p {
		c.p[i] ^= k.next()
	}
	s := words{data: salt}
	var l, r uint32
	next := func() (uint32, uint32) {
		if salt != nil {
			l ^= s.next()
			r ^= s.next()
		}
		l, r = c.encrypt(l, r)
		return l, r
	}
	for i := 0; i < len(c.p); i += 2 {
		c.p[i], c.p[i+1] = next()
	}
	for i := range c.s {
		for j := 0; j < len(c.s[i]); j += 2 {
			c.s[i][j], c.s[i][j+1] = next()
		}
	}
}

// EncryptWords enciphers one block given as two big-endian words.
func (c *Cipher) EncryptWords(l, r uint32) (uint32, uint32) { return c.encrypt(l, r) }
