package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	mathrand "math/rand/v2"

	"recursiveai.org/go/onecrypto/argon2"
	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/camellia"
	"recursiveai.org/go/onecrypto/ccm"
	"recursiveai.org/go/onecrypto/chacha20"
	"recursiveai.org/go/onecrypto/chacha20poly1305"
	"recursiveai.org/go/onecrypto/composite"
	"recursiveai.org/go/onecrypto/eax"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/keywrap"
	"recursiveai.org/go/onecrypto/legacy"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/ocb"
	"recursiveai.org/go/onecrypto/slhdsa"
	"recursiveai.org/go/onecrypto/x448"
)

// Not measured, because their memory accesses or running time depend on the
// secret by the definition of the algorithm, as their documentation says:
// scrypt, Argon2d and the later passes of Argon2id, bcrypt-pbkdf, Blowfish,
// CAST5 and RC2. LMS and XMSS signing is not measured either: what it does with
// the secret seed is hashing of fixed-length inputs, and which hash chains it
// walks follows from the message and randomizer, which the signature shows.
//
// Key generation for ML-DSA and ML-KEM from a secret seed samples a public
// matrix by rejection, so its time varies with a public value that differs from
// seed to seed; fixed against random seeds would report that, and it is left
// out. Reading an expanded key, and a composite key, samples the same matrix.
//
// Making a new key for Ed448, X448, Brainpool or finite-field Diffie-Hellman is
// not measured apart from the constructor that takes the secret: it draws the
// secret, draws again if it is out of range, which tells only about a value that
// is thrown away, and then does what the constructor does.

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// secrets gives class 0 the same secret every time and class 1 a fresh one.
// Both get a slice of their own, so that the two pools look alike in memory.
func secrets(fixed []byte, class int) []byte {
	if class == 0 {
		return append([]byte(nil), fixed...)
	}
	return random(len(fixed))
}

// onInput times op on an input of the two classes, copied into one buffer. The
// fixed input of class 0 is value.
func onInput(value []byte, op func(input []byte) error) func(int) sample {
	buffer := make([]byte, len(value))
	run := func() error { return op(buffer) }
	return func(class int) sample {
		input := placed(secrets(value, class))
		return sample{load: func() { copy(buffer, *input) }, run: run}
	}
}

// inputs are those of the target being measured. shuffle moves them between the
// places they lie in.
var inputs []*[]byte

// placed returns an input whose place in memory shuffle may change.
func placed(input []byte) *[]byte {
	input = bytes.Clone(input)
	inputs = append(inputs, &input)
	return &input
}

// shuffle gives every input the place of another of the same length, at random.
// How long an operation takes depends a little on where its input was copied
// from. An input that kept its place would add the same error to each of its
// measurements, and a million of them would show it as a difference between
// the classes. Each input keeps its contents, and only what was made with
// placed moves: nothing else may hold on to such a slice.
//
// Keys that are built before the measurements are objects that cannot be moved
// this way, and stay where they were made. That is so in x448/ecdh,
// brainpool*/ecdh and /sign, mldsa*/sign, SLH-DSA-*/sign, the /sign targets of
// the composites, ffdh2048/sharedsecret and sntrup761/decapsulate-key (which
// copies the key itself to one place, but not what it points to). A small
// difference reported by one of these may come from the places of its keys:
// see whether it keeps its sign from run to run, each of which makes new ones.
func shuffle() {
	bySize := map[int][]*[]byte{}
	for _, p := range inputs {
		bySize[len(*p)] = append(bySize[len(*p)], p)
	}
	for _, group := range bySize {
		places, contents := make([][]byte, len(group)), make([][]byte, len(group))
		for i, p := range group {
			places[i], contents[i] = *p, bytes.Clone(*p)
		}
		for i, from := range mathrand.Perm(len(group)) {
			copy(places[from], contents[i])
			*group[i] = places[from]
		}
	}
}

// eitherInput is onInput for two classes made by the caller.
func eitherInput(size int, make func(class int) []byte, op func([]byte) error) func(int) sample {
	buffer := bytes.Repeat([]byte{0}, size)
	run := func() error { return op(buffer) }
	return func(class int) sample {
		data := make(class)
		if len(data) != size {
			panic("input of the wrong size")
		}
		input := placed(data)
		return sample{load: func() { copy(buffer, *input) }, run: run}
	}
}

// message is where every message of freshMessage lies, so that no sample has a
// place of its own for it.
var message = make([]byte, 64)

// freshMessage wraps op with a message that is new for every measurement in
// both classes: it is public, and a fixed one would make a fixed key look
// different from random ones.
func freshMessage(op func(message []byte) error) sample {
	return sample{
		load: func() { rand.Read(message) },
		run:  func() error { return op(message) },
	}
}

// compared keeps the result of a control alive.
var compared bool

// leakyEqual stops at the first difference. It exists to be reported.
//
//go:noinline
func leakyEqual(a, b []byte) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// controls are the leaky comparison and the constant-time one, in that order,
// on the same inputs: equal to the reference in class 0, random in class 1.
func controls() []target {
	compare := func(name string, equal func(a, b []byte) bool) target {
		return target{name: name, classes: "equal / random", build: func() func(int) sample {
			reference := random(4096)
			return onInput(reference, func(in []byte) error {
				// No branch on the result: it would be timed too.
				compared = equal(in, reference)
				return nil
			})
		}}
	}
	return []target{
		compare("control/leaky-compare", leakyEqual),
		compare("control/constant-compare", func(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }),
	}
}

func aeadTargets(name string, keySize int, newAEAD func(key []byte) (cipher.AEAD, error)) []target {
	const size = 1350
	seal := func(a cipher.AEAD, plaintext []byte) []byte {
		return a.Seal(nil, make([]byte, a.NonceSize()), plaintext, nil)
	}
	return []target{
		{name: name + "/seal-key", classes: "fixed key / random key", build: func() func(int) sample {
			plaintext := random(size)
			return onInput(random(keySize), func(key []byte) error {
				a, err := newAEAD(key)
				if err != nil {
					return err
				}
				seal(a, plaintext)
				return nil
			})
		}},
		{name: name + "/seal-plaintext", classes: "zero plaintext / random plaintext", build: func() func(int) sample {
			a := must(newAEAD(random(keySize)))
			return onInput(make([]byte, size), func(plaintext []byte) error { seal(a, plaintext); return nil })
		}},
		// Both classes are refused, so only where the tag first differs
		// sets them apart.
		{name: name + "/open-tag", classes: "first tag byte wrong / last tag byte wrong", want: fails, build: func() func(int) sample {
			a := must(newAEAD(random(keySize)))
			sealed := seal(a, random(size))
			nonce := make([]byte, a.NonceSize())
			return eitherInput(len(sealed), func(class int) []byte {
				wrong := append([]byte(nil), sealed...)
				if class == 0 {
					wrong[len(wrong)-a.Overhead()] ^= 1
				} else {
					wrong[len(wrong)-1] ^= 1
				}
				return wrong
			}, func(in []byte) error { _, err := a.Open(nil, nonce, in, nil); return err })
		}},
	}
}

// rawWrap is the wrapping function W of RFC 3394 2.2.1 with the initial value
// left to the caller, to make wrapped data that fails in a chosen way.
func rawWrap(block cipher.Block, iv uint64, plaintext []byte) []byte {
	n := len(plaintext) / 8
	out := make([]byte, 8+len(plaintext))
	copy(out[8:], plaintext)
	var b [16]byte
	a := iv
	for j := range 6 {
		for i := 1; i <= n; i++ {
			binary.BigEndian.PutUint64(b[:8], a)
			copy(b[8:], out[8*i:])
			block.Encrypt(b[:], b[:])
			a = binary.BigEndian.Uint64(b[:8]) ^ uint64(n*j+i)
			copy(out[8*i:], b[8:])
		}
	}
	binary.BigEndian.PutUint64(out, a)
	return out
}

func keywrapTargets() []target {
	unwrap := func(name, classes string, padded bool, iv func(class int) uint64) target {
		return target{name: name, classes: classes, want: fails, build: func() func(int) sample {
			block := must(aes.NewCipher(random(32)))
			return eitherInput(40, func(class int) []byte { return rawWrap(block, iv(class), random(32)) }, func(in []byte) error {
				if padded {
					_, err := keywrap.UnwrapPadded(block, in)
					return err
				}
				_, err := keywrap.Unwrap(block, in)
				return err
			})
		}}
	}
	return []target{
		{name: "keywrap/wrap", classes: "zero key data / random key data", build: func() func(int) sample {
			block := must(aes.NewCipher(random(32)))
			return onInput(make([]byte, 32), func(in []byte) error { _, err := keywrap.Wrap(block, in); return err })
		}},
		// RFC 3394 2.2.3.1: the initial value is A6A6A6A6A6A6A6A6.
		unwrap("keywrap/unwrap-check", "first check byte wrong / last check byte wrong", false, func(class int) uint64 {
			if class == 0 {
				return 0xa6a6a6a6a6a6a6a6 ^ 1<<56
			}
			return 0xa6a6a6a6a6a6a6a6 ^ 1
		}),
		// RFC 5649 3: A65959A6 and the length; 32 octets of blocks hold 25 to 32.
		unwrap("keywrap/unwrap-padded", "wrong constant / right constant, impossible length", true, func(class int) uint64 {
			if class == 0 {
				return 0xa65959a700000020
			}
			return 0xa65959a600000040
		}),
	}
}

type decrypter interface{ Decrypt(dst, src []byte) }

func blockTargets() []target {
	legacyKey := func(name string, size int, newCipher func([]byte) (decrypter, error)) target {
		return target{name: name + "/decrypt-key", classes: "fixed key / random key", build: func() func(int) sample {
			in, out := random(16), make([]byte, 16)
			return onInput(random(size), func(key []byte) error {
				c, err := newCipher(key)
				if err != nil {
					return err
				}
				c.Decrypt(out, in)
				return nil
			})
		}}
	}
	return []target{
		{name: "camellia/encrypt-key", classes: "fixed key / random key", build: func() func(int) sample {
			in, out := random(16), make([]byte, 16)
			return onInput(random(32), func(key []byte) error {
				c, err := camellia.NewCipher(key)
				if err != nil {
					return err
				}
				c.Encrypt(out, in)
				return nil
			})
		}},
		{name: "camellia/encrypt-block", classes: "zero blocks / random blocks", build: func() func(int) sample {
			c, out := must(camellia.NewCipher(random(32))), make([]byte, 16)
			return onInput(make([]byte, 16*64), func(in []byte) error {
				for ; len(in) > 0; in = in[16:] {
					c.Encrypt(out, in)
				}
				return nil
			})
		}},
		legacyKey("camellia", 32, func(k []byte) (decrypter, error) {
			c, err := camellia.NewCipher(k)
			return decryptOnly{c}, err
		}),
		// The bulk modes run eight blocks at a time in code of their own.
		camelliaBulk("camellia/ctr-key", func(b cipher.Block, iv, out, in []byte) {
			cipher.NewCTR(b, iv).XORKeyStream(out, in)
		}),
		camelliaBulk("camellia/cbc-decrypt-key", func(b cipher.Block, iv, out, in []byte) {
			cipher.NewCBCDecrypter(b, iv).CryptBlocks(out, in)
		}),
		{name: "chacha20/xor-key", classes: "fixed key / random key", build: func() func(int) sample {
			nonce, in, out := random(chacha20.NonceSize), random(1350), make([]byte, 1350)
			return onInput(random(chacha20.KeySize), func(key []byte) error {
				c, err := chacha20.NewCipher(key, nonce)
				if err != nil {
					return err
				}
				c.XORKeyStream(out, in)
				return nil
			})
		}},
		{name: "ripemd160/input", classes: "zero input / random input", build: func() func(int) sample {
			h, out := legacy.NewRIPEMD160(), make([]byte, 0, 20)
			return onInput(make([]byte, 256), func(in []byte) error {
				h.Reset()
				h.Write(in)
				h.Sum(out)
				return nil
			})
		}},
		unpadTarget("legacy/unpad-check", "first padding octet wrong / last padding octet wrong", fails, func(class int) []byte {
			b := padded(16)
			if class == 0 {
				b[16] ^= 1
			} else {
				b[30] ^= 1
			}
			return b
		}),
		unpadTarget("legacy/unpad-length", "one octet of padding / a block of padding", succeeds, func(class int) []byte {
			return padded(1 + 15*class)
		}),
		legacyKey("twofish", 32, func(k []byte) (decrypter, error) { return legacy.NewTwofish(k) }),
		legacyKey("idea", 16, func(k []byte) (decrypter, error) { return legacy.NewIDEA(k) }),
		// Argon2i reads memory in an order that does not depend on the password.
		{name: "argon2i/password", classes: "fixed password / random password", build: func() func(int) sample {
			salt := random(16)
			params := argon2.Params{Mode: argon2.I, Passes: 1, Memory: 64, Lanes: 1}
			return onInput(random(32), func(password []byte) error {
				_, err := argon2.Key(password, salt, params, 32)
				return err
			})
		}},
	}
}

// decryptOnly makes a cipher.Block a decrypter.
type decryptOnly struct{ cipher.Block }

func camelliaBulk(name string, crypt func(b cipher.Block, iv, out, in []byte)) target {
	return target{name: name, classes: "fixed key / random key", build: func() func(int) sample {
		iv, in, out := random(16), random(1024), make([]byte, 1024)
		return onInput(random(32), func(key []byte) error {
			c, err := camellia.NewCipher(key)
			if err != nil {
				return err
			}
			crypt(c, iv, out, in)
			return nil
		})
	}}
}

// padded is two blocks of 16 octets that end in n octets of PKCS #7 padding.
func padded(n int) []byte {
	b := random(32)
	for i := 32 - n; i < 32; i++ {
		b[i] = byte(n)
	}
	return b
}

func unpadTarget(name, classes string, want outcome, input func(class int) []byte) target {
	return target{name: name, classes: classes, want: want, build: func() func(int) sample {
		return eitherInput(32, input, func(in []byte) error { _, err := legacy.UnpadPKCS7(in, 16); return err })
	}}
}

// Signing with Ed448 remembers the public keys of recent seeds, in ed448Places
// places chosen by the first octet of the public key. A key that lost its place
// to another has its public key computed again by its next signature, which
// does more work and leaves the processor in another state for the one after.
// With more keys than places, random keys lose theirs far more often than a
// fixed one, and the difference shows as one of a few nanoseconds between the
// classes although no secret causes it. The keys of the Ed448 targets therefore
// each have a place of their own (ed448/recent.go).
const ed448Places = 32

// rememberedPlaces are those already taken by a key of the target.
type rememberedPlaces map[int]bool

// take claims the place of an Ed448 public key, and reports whether it was free.
func (p rememberedPlaces) take(public []byte) bool {
	place := int(public[0]) % ed448Places
	free := !p[place]
	p[place] = true
	return free
}

func curveTargets() []target {
	all := []target{
		{name: "ed448/newkey", classes: "fixed seed / random seed", build: func() func(int) sample {
			return onInput(random(ed448.SeedSize), func(seed []byte) error { ed448.NewKeyFromSeed(seed); return nil })
		}},
		{name: "ed448/sign", classes: "fixed key / random key", pool: ed448Places - 1, build: func() func(int) sample {
			fixed := ed448.NewKeyFromSeed(random(ed448.SeedSize))
			places := rememberedPlaces{}
			places.take(fixed.Public().(ed448.PublicKey))
			key := make(ed448.PrivateKey, ed448.PrivateKeySize)
			return func(class int) sample {
				own := fixed
				for class == 1 {
					own = ed448.NewKeyFromSeed(random(ed448.SeedSize))
					if places.take(own.Public().(ed448.PublicKey)) {
						break
					}
				}
				input := placed(own)
				s := freshMessage(func(m []byte) error { ed448.Sign(key, m); return nil })
				// Sign once untimed, so that the timed call finds its public
				// key remembered and follows a signature with the same key.
				fill := s.load
				s.load = func() { copy(key, *input); ed448.Sign(key, nil); fill() }
				return s
			}
		}},
		{name: "x448/newkey", classes: "fixed key / random key", build: func() func(int) sample {
			return onInput(random(x448.PrivateKeySize), func(k []byte) error { _, err := x448.NewPrivateKey(k); return err })
		}},
		{name: "x448/ecdh", classes: "fixed key / random key", build: func() func(int) sample {
			fixed := random(x448.PrivateKeySize)
			peer := must(x448.GenerateKey(rand.Reader)).PublicKey()
			return func(class int) sample {
				key := must(x448.NewPrivateKey(secrets(fixed, class)))
				return sample{run: func() error { _, err := key.ECDH(peer); return err }}
			}
		}},
	}
	for _, c := range []struct {
		name  string
		curve *brainpool.Curve
	}{{"brainpoolP256r1", brainpool.P256r1()}, {"brainpoolP384r1", brainpool.P384r1()}, {"brainpoolP512r1", brainpool.P512r1()}} {
		// keys makes one private key of each class from its encoding, so that
		// both are built the same way.
		keys := func() func(int) *brainpool.PrivateKey {
			scalar := func() []byte { return must(brainpool.GenerateKey(c.curve, rand.Reader)).Bytes() }
			fixed := scalar()
			return func(class int) *brainpool.PrivateKey {
				encoded := append([]byte(nil), fixed...)
				if class == 1 {
					encoded = scalar()
				}
				return must(brainpool.NewPrivateKey(c.curve, encoded))
			}
		}
		all = append(all,
			target{name: c.name + "/newkey", classes: "fixed key / random key", build: func() func(int) sample {
				scalar := func() []byte { return must(brainpool.GenerateKey(c.curve, rand.Reader)).Bytes() }
				fixed := scalar()
				return eitherInput(len(fixed), func(class int) []byte {
					if class == 0 {
						return append([]byte(nil), fixed...)
					}
					return scalar()
				}, func(b []byte) error { _, err := brainpool.NewPrivateKey(c.curve, b); return err })
			}},
			target{name: c.name + "/ecdh", classes: "fixed key / random key", build: func() func(int) sample {
				key, peer := keys(), must(brainpool.GenerateKey(c.curve, rand.Reader)).PublicKey()
				return func(class int) sample {
					k := key(class)
					return sample{run: func() error { _, err := k.ECDH(peer); return err }}
				}
			}},
			target{name: c.name + "/sign", classes: "fixed key / random key", build: func() func(int) sample {
				key := keys()
				return func(class int) sample {
					k := key(class)
					return freshMessage(func(m []byte) error { _, err := brainpool.SignASN1(rand.Reader, k, m[:32]); return err })
				}
			}},
		)
	}
	return all
}

// mlkemTargets measure decapsulation with one key. FIPS 203 6.3: a rejected
// ciphertext must not show in the time, nor must the message inside one.
func mlkemTargets(name string, newKey func() *mlkem.DecapsulationKey) []target {
	build := func(input func(class int, valid func() []byte) []byte) func() func(int) sample {
		return func() func(int) sample {
			key := newKey()
			valid := func() []byte {
				_, ct := key.EncapsulationKey().Encapsulate()
				return ct
			}
			return eitherInput(len(valid()), func(class int) []byte { return input(class, valid) },
				func(ct []byte) error { _, err := key.Decapsulate(ct); return err })
		}
	}
	var fixed []byte
	return []target{
		{name: name + "/decapsulate-rejection", classes: "valid ciphertext / altered ciphertext", build: build(func(class int, valid func() []byte) []byte {
			ct := valid()
			if class == 1 {
				ct[0] ^= 1
			}
			return ct
		})},
		{name: name + "/decapsulate-message", classes: "one ciphertext / random ciphertexts", build: func() func(int) sample {
			fixed = nil
			return build(func(class int, valid func() []byte) []byte {
				if class == 1 {
					return valid()
				}
				if fixed == nil {
					fixed = valid()
				}
				return append([]byte(nil), fixed...)
			})()
		}},
	}
}

func latticeTargets() []target {
	var all []target
	for _, p := range []struct {
		name   string
		params *mldsa.Parameters
	}{{"mldsa44", mldsa.MLDSA44()}, {"mldsa65", mldsa.MLDSA65()}, {"mldsa87", mldsa.MLDSA87()}} {
		// Signing is hedged, so the number of rounds varies in both classes
		// alike.
		all = append(all, target{name: p.name + "/sign", classes: "fixed key / random key", build: func() func(int) sample {
			fixed := random(mldsa.SeedSize)
			return func(class int) sample {
				key := must(mldsa.NewPrivateKey(p.params, secrets(fixed, class)))
				return freshMessage(func(m []byte) error { _, err := key.Sign(nil, m, nil); return err })
			}
		}})
	}
	all = append(all, mlkemTargets("mlkem512", func() *mlkem.DecapsulationKey {
		return must(mlkem.GenerateKey(mlkem.MLKEM512()))
	})...)
	// The standard library encapsulates at the other sizes. FIPS 203 6.2: the
	// message is the secret input.
	all = append(all, target{name: "mlkem512/encapsulate", classes: "zero message / random message", build: func() func(int) sample {
		ek := must(mlkem.GenerateKey(mlkem.MLKEM512())).EncapsulationKey()
		return onInput(make([]byte, mlkem.MessageSize), func(m []byte) error { _, _, err := ek.EncapsulateDerandomized(m); return err })
	}})
	// A key imported in expanded form is used by our own code at every size.
	all = append(all, mlkemTargets("mlkem768-expanded", func() *mlkem.DecapsulationKey {
		key := must(mlkem.GenerateKey(mlkem.MLKEM768()))
		return must(mlkem.NewDecapsulationKeyFromExpanded(mlkem.MLKEM768(), key.Expanded()))
	})...)
	for _, set := range []slhdsa.ParameterSet{slhdsa.SHA2_128f, slhdsa.SHAKE_128f, slhdsa.SHA2_256f} {
		all = append(all, target{name: set.String() + "/newkey", classes: "fixed seed / random seed", pool: 32, build: func() func(int) sample {
			return onInput(random(set.SeedSize()), func(seed []byte) error { _, err := slhdsa.NewPrivateKey(set, seed); return err })
		}})
		all = append(all, target{name: set.String() + "/sign", classes: "fixed key / random key", pool: 32, build: func() func(int) sample {
			fixed := random(set.SeedSize())
			return func(class int) sample {
				key := must(slhdsa.NewPrivateKey(set, secrets(fixed, class)))
				return freshMessage(func(m []byte) error { _, err := key.Sign(nil, m, nil); return err })
			}
		}})
	}
	return all
}

// compositeTargets cover the composites whose traditional half is not RSA,
// which is the standard library's.
func compositeTargets() []target {
	var all []target
	for _, c := range []struct {
		name string
		alg  composite.KEMAlgorithm
	}{
		{"mlkem768-x25519", composite.MLKEM768_X25519_SHA3_256},
		{"mlkem768-brainpoolP256r1", composite.MLKEM768_ECDH_BrainpoolP256r1_SHA3_256},
		{"mlkem1024-x448", composite.MLKEM1024_X448_SHA3_256},
	} {
		all = append(all, target{name: c.name + "/decapsulate-rejection", classes: "valid ciphertext / altered ML-KEM part", build: func() func(int) sample {
			key := must(composite.GenerateDecapsulationKey(c.alg))
			encapsulate := func() []byte {
				_, ct, err := key.EncapsulationKey().Encapsulate()
				if err != nil {
					panic(err)
				}
				return ct
			}
			return eitherInput(len(encapsulate()), func(class int) []byte {
				ct := encapsulate()
				if class == 1 {
					ct[0] ^= 1
				}
				return ct
			}, func(ct []byte) error { _, err := key.Decapsulate(ct); return err })
		}})
	}
	for _, c := range []struct {
		name string
		alg  composite.SignatureAlgorithm
	}{
		{"mldsa65-ed25519", composite.MLDSA65_Ed25519_SHA512},
		{"mldsa65-brainpoolP256r1", composite.MLDSA65_ECDSA_BrainpoolP256r1_SHA512},
		{"mldsa87-ed448", composite.MLDSA87_Ed448_SHAKE256},
	} {
		// Only the composite with Ed448 has a traditional half that remembers
		// anything about its keys; see ed448Places.
		remembers := c.alg == composite.MLDSA87_Ed448_SHAKE256
		all = append(all, target{name: c.name + "/sign", classes: "fixed key / random key", pool: ed448Places - 1, build: func() func(int) sample {
			places := rememberedPlaces{}
			newKey := func() *composite.PrivateKey {
				for {
					key := must(composite.GenerateKey(c.alg))
					// The Ed448 public key ends that of the composite.
					public := key.PublicKey().Bytes()
					if !remembers || places.take(public[len(public)-ed448.PublicKeySize:]) {
						return key
					}
				}
			}
			fixed := newKey().Bytes()
			return func(class int) sample {
				var key *composite.PrivateKey
				if class == 0 {
					key = must(composite.NewPrivateKey(c.alg, fixed))
				} else {
					// Built from its encoding, as the fixed key is.
					key = must(composite.NewPrivateKey(c.alg, newKey().Bytes()))
				}
				s := freshMessage(func(m []byte) error { _, err := key.Sign(nil, m, nil); return err })
				// As for Ed448 alone.
				fill := s.load
				s.load = func() { key.Sign(nil, nil, nil); fill() }
				return s
			}
		}})
	}
	return all
}

func targets() []target {
	var all []target
	all = append(all, aeadTargets("chacha20poly1305", 32, chacha20poly1305.New)...)
	for _, mode := range []struct {
		name string
		new  func(cipher.Block) (cipher.AEAD, error)
	}{{"ocb", ocb.New}, {"eax", eax.New}, {"ccm", ccm.New}} {
		all = append(all, aeadTargets(mode.name, 16, func(key []byte) (cipher.AEAD, error) {
			block, err := aes.NewCipher(key)
			if err != nil {
				return nil, err
			}
			return mode.new(block)
		})...)
	}
	all = append(all, keywrapTargets()...)
	all = append(all, blockTargets()...)
	all = append(all, curveTargets()...)
	all = append(all, latticeTargets()...)
	all = append(all, compositeTargets()...)
	all = append(all, sntrup761Targets()...)
	all = append(all, ffdhTargets()...)
	all = append(all, macTargets()...)
	return append(all, messageTargets()...)
}

type mismatch struct{}

func (mismatch) Error() string { return "not equal" }
