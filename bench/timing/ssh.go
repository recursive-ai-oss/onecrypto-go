package main

// The primitives of the SSH protocols: sntrup761, finite-field Diffie-Hellman,
// UMAC and Poly1305.

import (
	"crypto/rand"
	"io"

	"recursiveai.org/go/onecrypto/ffdh"
	"recursiveai.org/go/onecrypto/poly1305"
	"recursiveai.org/go/onecrypto/sntrup761"
	"recursiveai.org/go/onecrypto/umac"
)

// tape stands in for crypto/rand.Reader, so that the randomness an operation
// draws is an input like any other. crypto/rand.Read documents that it reads
// from a Reader that was replaced.
type tape struct {
	data []byte
	at   int
}

func (t *tape) Read(p []byte) (int, error) {
	n := copy(p, t.data[t.at:])
	if n == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	t.at += n
	return n, nil
}

// recorder keeps what is read from a source.
type recorder struct {
	source io.Reader
	read   []byte
}

func (r *recorder) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	r.read = append(r.read, p[:n]...)
	return n, err
}

// withReader runs f with r as the source of randomness.
func withReader(r io.Reader, f func()) {
	old := rand.Reader
	rand.Reader = r
	defer func() { rand.Reader = old }()
	f()
}

// onTape times op, with the randomness of the two classes read from one buffer.
func onTape(size int, input func(class int) []byte, op func() error) func(int) sample {
	source := &tape{data: make([]byte, size)}
	var err error
	run := func() error {
		source.at = 0
		withReader(source, func() { err = op() })
		return err
	}
	return func(class int) sample {
		data := input(class)
		if len(data) != size {
			panic("tape of the wrong size")
		}
		kept := placed(data)
		return sample{load: func() { copy(source.data, *kept) }, run: run}
	}
}

// "NTRU Prime: round 3", section 3: key generation draws a word for each of the
// 761 coefficients of g, again until g has an inverse, then the words of f and
// the 191 octets of rho. Encapsulation draws the words of its short element.
const (
	sntrupWords   = 4 * 761
	sntrupKeyTape = 2*sntrupWords + 191
)

// keyTape returns randomness from which key generation keeps the first g it
// draws. How many it draws is a matter of values that are thrown away, and would
// show as a difference between the classes.
func keyTape() []byte {
	for range 1000 {
		r := &recorder{source: rand.Reader}
		withReader(r, func() { must(sntrup761.GenerateKey()) })
		if len(r.read) == sntrupKeyTape {
			return r.read
		}
	}
	panic("key generation does not read the randomness expected of it")
}

func sntrup761Targets() []target {
	newKey := func() *sntrup761.DecapsulationKey { return must(sntrup761.GenerateKey()) }
	// encapsulate makes a ciphertext for key.
	encapsulate := func(key *sntrup761.DecapsulationKey) []byte {
		_, ct := key.EncapsulationKey().Encapsulate()
		return ct
	}
	// decapsulate times one key on the ciphertexts of the two classes. A
	// ciphertext that is rejected is no error.
	decapsulate := func(name, classes string, input func(class int, key, other *sntrup761.DecapsulationKey) []byte) target {
		return target{name: name, classes: classes, build: func() func(int) sample {
			key, other := newKey(), newKey()
			return eitherInput(sntrup761.CiphertextSize, func(class int) []byte { return input(class, key, other) },
				func(ct []byte) error { _, err := key.Decapsulate(ct); return err })
		}}
	}
	return []target{
		// Only the confirmation hash, at the end, is altered: both classes
		// decrypt the same way up to the comparison.
		decapsulate("sntrup761/decapsulate-rejection", "valid ciphertext / altered confirmation", func(class int, key, _ *sntrup761.DecapsulationKey) []byte {
			ct := encapsulate(key)
			ct[len(ct)-1] ^= byte(class)
			return ct
		}),
		// A ciphertext for another key decrypts to an element of the wrong
		// weight, which is replaced.
		decapsulate("sntrup761/decapsulate-foreign", "ciphertext for this key / for another key", func(class int, key, other *sntrup761.DecapsulationKey) []byte {
			if class == 1 {
				return encapsulate(other)
			}
			return encapsulate(key)
		}),
		// Each key gets a new ciphertext of its own every time, so that what
		// is public is distributed alike in both classes.
		{name: "sntrup761/decapsulate-key", classes: "fixed key / random key", build: func() func(int) sample {
			fixed, key := newKey(), new(sntrup761.DecapsulationKey)
			buffer := make([]byte, sntrup761.CiphertextSize)
			run := func() error { _, err := key.Decapsulate(buffer); return err }
			return func(class int) sample {
				own := fixed
				if class == 1 {
					own = newKey()
				}
				ct := placed(encapsulate(own))
				return sample{load: func() { *key = *own; copy(buffer, *ct) }, run: run}
			}
		}},
		// The public key and its hash are the same in both classes; f, 1/g and
		// rho differ. Reading a key does not check that they belong together.
		{name: "sntrup761/import-key", classes: "fixed secrets / random secrets", build: func() func(int) sample {
			fixed := newKey().Bytes()
			small := (sntrup761.DecapsulationKeySize - sntrup761.EncapsulationKeySize - 32) / 3
			return eitherInput(len(fixed), func(class int) []byte {
				b := append([]byte(nil), fixed...)
				if class == 1 {
					other := newKey().Bytes()
					rho := 2*small + sntrup761.EncapsulationKeySize
					copy(b[:2*small], other)
					copy(b[rho:rho+small], other[rho:])
				}
				return b
			}, func(b []byte) error { _, err := sntrup761.NewDecapsulationKey(b); return err })
		}},
		// Zero words give a short element that the sorting network is handed
		// already in order.
		{name: "sntrup761/encapsulate", classes: "zero randomness / random randomness", build: func() func(int) sample {
			ek := newKey().EncapsulationKey()
			return onTape(sntrupWords, func(class int) []byte {
				if class == 0 {
					return make([]byte, sntrupWords)
				}
				return random(sntrupWords)
			}, func() error { ek.Encapsulate(); return nil })
		}},
		{name: "sntrup761/generatekey", classes: "fixed randomness / random randomness, no g drawn again", pool: 32, build: func() func(int) sample {
			fixed := keyTape()
			return onTape(sntrupKeyTape, func(class int) []byte {
				if class == 0 {
					return append([]byte(nil), fixed...)
				}
				return keyTape()
			}, func() error { _, err := sntrup761.GenerateKey(); return err })
		}},
	}
}

// ffdhTargets use exponents of the default 64 bytes: one that is all leading
// zeros but for its last bits, against ones that have none.
func ffdhTargets() []target {
	exponent := func(class int) []byte {
		if class == 0 {
			x := make([]byte, 64)
			x[63] = 2
			return x
		}
		x := random(64)
		x[0] |= 0x80
		return x
	}
	const classes = "exponent 2 in 512 bits / random with the top bit set"
	return []target{
		{name: "ffdh2048/newprivatekey", classes: classes, build: func() func(int) sample {
			g := ffdh.MODP2048()
			must(g.NewPrivateKey(exponent(1)))
			return eitherInput(64, exponent, func(x []byte) error { _, err := g.NewPrivateKey(x); return err })
		}},
		{name: "ffdh2048/sharedsecret", classes: classes, build: func() func(int) sample {
			g := ffdh.MODP2048()
			peer := must(g.GenerateKey()).PublicKey().Bytes()
			return func(class int) sample {
				key := must(g.NewPrivateKey(exponent(class)))
				return sample{run: func() error { _, err := key.SharedSecret(peer); return err }}
			}
		}},
	}
}

// wrongTag alters the first octet of a tag in class 0 and the last in class 1.
func wrongTag(tag []byte) func(class int) []byte {
	return func(class int) []byte {
		wrong := append([]byte(nil), tag...)
		wrong[class*(len(wrong)-1)] ^= 1
		return wrong
	}
}

func macTargets() []target {
	const size = 4096
	nonce := []byte{0, 0, 0, 0, 0, 0, 0, 1}
	umacSum := func(name string, size int) target {
		return target{name: name, classes: "zero message / random message", build: func() func(int) sample {
			m, tag := must(umac.New128(random(umac.KeySize))), make([]byte, 0, umac.MaxTagSize)
			return onInput(make([]byte, size), func(message []byte) error {
				m.Write(message)
				m.Sum(tag, nonce)
				return nil
			})
		}}
	}
	polySum := func(key, message []byte) []byte {
		m := must(poly1305.New(key))
		m.Write(message)
		return m.Sum(nil)
	}
	return []target{
		{name: "umac/sum-key", classes: "fixed key / random key", build: func() func(int) sample {
			message, tag := random(size), make([]byte, 0, umac.MaxTagSize)
			return onInput(random(umac.KeySize), func(key []byte) error {
				m, err := umac.New128(key)
				if err != nil {
					return err
				}
				m.Write(message)
				m.Sum(tag, nonce)
				return nil
			})
		}},
		umacSum("umac/sum-message", size),
		// Past 2^17 octets the second layer goes on in 128 bits (RFC 4418
		// 5.3.1).
		umacSum("umac/sum-long-message", 1<<17+4096),
		{name: "umac/verify-tag", classes: "first tag byte wrong / last tag byte wrong", want: fails, build: func() func(int) sample {
			m, message := must(umac.New128(random(umac.KeySize))), random(64)
			m.Write(message)
			tag := m.Sum(nil, nonce)
			return eitherInput(len(tag), wrongTag(tag), func(in []byte) error {
				m.Write(message)
				if m.Verify(nonce, in) {
					return nil
				}
				return mismatch{}
			})
		}},
		{name: "poly1305/sum-key", classes: "fixed key / random key", build: func() func(int) sample {
			message := random(size)
			return onInput(random(poly1305.KeySize), func(key []byte) error { polySum(key, message); return nil })
		}},
		// RFC 8439 2.5 and appendix A.3: with r = 2, a block of ones leaves the
		// accumulator above 2^130-5, where the last reduction subtracts it, and
		// a random block does not.
		{name: "poly1305/sum-message", classes: "accumulator above the prime / below it", build: func() func(int) sample {
			key := make([]byte, poly1305.KeySize)
			key[0] = 2
			return eitherInput(16, func(class int) []byte {
				if class == 1 {
					return random(16)
				}
				b := make([]byte, 16)
				for i := range b {
					b[i] = 0xff
				}
				return b
			}, func(message []byte) error { polySum(key, message); return nil })
		}},
		// A MAC is closed by its first Verify, so each measurement makes one.
		{name: "poly1305/verify-tag", classes: "first tag byte wrong / last tag byte wrong", want: fails, build: func() func(int) sample {
			key, message := random(poly1305.KeySize), random(64)
			return eitherInput(poly1305.TagSize, wrongTag(polySum(key, message)), func(in []byte) error {
				m, err := poly1305.New(key)
				if err != nil {
					return err
				}
				m.Write(message)
				if m.Verify(in) {
					return nil
				}
				return mismatch{}
			})
		}},
	}
}
