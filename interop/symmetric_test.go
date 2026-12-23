package interop

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/dsa" //lint:ignore SA1019 the keys this package reads are of this type
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	peax "github.com/ProtonMail/go-crypto/eax"
	pocb "github.com/ProtonMail/go-crypto/ocb"
	pccm "github.com/pion/dtls/v3/pkg/crypto/ccm"
	xcast5 "golang.org/x/crypto/cast5"
	xchacha "golang.org/x/crypto/chacha20poly1305"
	xripemd "golang.org/x/crypto/ripemd160"
	xscrypt "golang.org/x/crypto/scrypt"
	xtwofish "golang.org/x/crypto/twofish"

	"recursiveai.org/go/onecrypto/bcryptpbkdf"
	"recursiveai.org/go/onecrypto/camellia"
	"recursiveai.org/go/onecrypto/ccm"
	"recursiveai.org/go/onecrypto/chacha20poly1305"
	"recursiveai.org/go/onecrypto/eax"
	"recursiveai.org/go/onecrypto/legacy"
	"recursiveai.org/go/onecrypto/ocb"
	"recursiveai.org/go/onecrypto/scrypt"
)

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// compareAEADs seals random messages with both and opens each one's output with
// the other.
func compareAEADs(t *testing.T, r *mrand.Rand, ours, theirs cipher.AEAD) {
	t.Helper()
	nonce, aad := random(r, ours.NonceSize()), random(r, r.IntN(100))
	plain := random(r, r.IntN(300))
	a, b := ours.Seal(nil, nonce, plain, aad), theirs.Seal(nil, nonce, plain, aad)
	if !bytes.Equal(a, b) {
		t.Fatalf("nonce %d, tag %d, %d bytes: outputs differ", ours.NonceSize(), ours.Overhead(), len(plain))
	}
	got, err := ours.Open(nil, nonce, b, aad)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Open: %v", err)
	}
}

func TestOCB(t *testing.T) {
	r := mrand.New(mrand.NewPCG(5, 6))
	for range 3000 {
		b := must[cipher.Block](t)(aes.NewCipher(random(r, 16+8*r.IntN(3))))
		nonce, tag := 1+r.IntN(15), 8+r.IntN(9)
		compareAEADs(t, r, must[cipher.AEAD](t)(ocb.NewWithSizes(b, nonce, tag)),
			must[cipher.AEAD](t)(pocb.NewOCBWithNonceAndTagSize(b, nonce, tag)))
	}
}

func TestEAX(t *testing.T) {
	r := mrand.New(mrand.NewPCG(7, 8))
	for range 3000 {
		b := must[cipher.Block](t)(aes.NewCipher(random(r, 16+8*r.IntN(3))))
		nonce, tag := 1+r.IntN(40), 12+r.IntN(5)
		compareAEADs(t, r, must[cipher.AEAD](t)(eax.NewWithSizes(b, nonce, tag)),
			must[cipher.AEAD](t)(peax.NewEAXWithNonceAndTagSize(b, nonce, tag)))
	}
}

func TestCCM(t *testing.T) {
	r := mrand.New(mrand.NewPCG(9, 10))
	for range 3000 {
		b := must[cipher.Block](t)(aes.NewCipher(random(r, 16+8*r.IntN(3))))
		nonce, tag := 7+r.IntN(7), 4+2*r.IntN(7)
		other, err := pccm.NewCCM(b, tag, nonce)
		if err != nil {
			t.Fatal(err)
		}
		compareAEADs(t, r, must[cipher.AEAD](t)(ccm.NewWithSizes(b, nonce, tag)), other)
	}
}

func TestChaCha20Poly1305(t *testing.T) {
	r := mrand.New(mrand.NewPCG(11, 12))
	for range 5000 {
		key := random(r, 32)
		compareAEADs(t, r, must[cipher.AEAD](t)(chacha20poly1305.New(key)), must[cipher.AEAD](t)(xchacha.New(key)))
	}
}

func TestScrypt(t *testing.T) {
	r := mrand.New(mrand.NewPCG(13, 14))
	for range 200 {
		n, rr, p := 2<<r.IntN(8), 1+r.IntN(10), 1+r.IntN(5)
		password, salt, length := random(r, r.IntN(100)), random(r, r.IntN(40)), 1+r.IntN(200)
		want := must[[]byte](t)(xscrypt.Key(password, salt, n, rr, p, length))
		got := must[[]byte](t)(scrypt.Key(password, salt, scrypt.Params{N: n, R: rr, P: p}, length))
		if !bytes.Equal(got, want) {
			t.Fatalf("N=%d r=%d p=%d: keys differ", n, rr, p)
		}
	}
}

// golang.org/x/crypto encrypts, this module decrypts.
func compareBlocks(t *testing.T, ours legacy.Cipher, theirs cipher.Block, ct []byte) {
	t.Helper()
	want, got := make([]byte, len(ct)), make([]byte, len(ct))
	theirs.Decrypt(want, ct)
	ours.Decrypt(got, ct)
	if !bytes.Equal(got, want) {
		t.Fatal("blocks differ")
	}
}

func TestCAST5(t *testing.T) {
	r := mrand.New(mrand.NewPCG(15, 16))
	for range 2000 {
		// golang.org/x/crypto takes 16-byte keys only.
		key := random(r, 16)
		compareBlocks(t, must[*legacy.CAST5](t)(legacy.NewCAST5(key)),
			must[*xcast5.Cipher](t)(xcast5.NewCipher(key)), random(r, 8))
	}
}

func TestTwofish(t *testing.T) {
	r := mrand.New(mrand.NewPCG(17, 18))
	for range 2000 {
		key := random(r, 16+8*r.IntN(3))
		compareBlocks(t, must[*legacy.Twofish](t)(legacy.NewTwofish(key)),
			must[*xtwofish.Cipher](t)(xtwofish.NewCipher(key)), random(r, 16))
	}
}

func TestRIPEMD160(t *testing.T) {
	r := mrand.New(mrand.NewPCG(19, 20))
	for n := range 1000 {
		data := random(r, n)
		a, b := legacy.NewRIPEMD160(), xripemd.New()
		cut := r.IntN(n + 1)
		for _, piece := range [][]byte{data[:cut], data[cut:]} {
			a.Write(piece)
			b.Write(piece)
		}
		if !bytes.Equal(a.Sum(nil), b.Sum(nil)) {
			t.Fatalf("%d bytes: digests differ", n)
		}
	}
}

// opensslPipe runs the command line tool on input, skipping the test without it.
func opensslPipe(t *testing.T, input []byte, args ...string) []byte {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not found")
	}
	cmd := exec.Command("openssl", args...)
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("openssl %v: %v", args, err)
	}
	return out
}

func TestOpenSSLCiphers(t *testing.T) {
	r := mrand.New(mrand.NewPCG(21, 22))
	wrap := func(key []byte) (legacy.Cipher, error) {
		b, err := camellia.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return legacy.FromBlock(b), nil
	}
	for _, c := range []struct {
		name   string
		keyLen int
		new    func([]byte) (legacy.Cipher, error)
	}{
		{"camellia-128", 16, wrap},
		{"camellia-192", 24, wrap},
		{"camellia-256", 32, wrap},
		{"idea", 16, func(k []byte) (legacy.Cipher, error) { return legacy.NewIDEA(k) }},
		{"cast5", 16, func(k []byte) (legacy.Cipher, error) { return legacy.NewCAST5(k) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			for range 20 {
				key := random(r, c.keyLen)
				block := must[legacy.Cipher](t)(c.new(key))
				iv, plain := random(r, block.BlockSize()), random(r, 40*block.BlockSize())
				for _, mode := range []string{"cbc", "cfb"} {
					ct := opensslPipe(t, plain, "enc", "-"+c.name+"-"+mode, "-nopad",
						"-K", hex.EncodeToString(key), "-iv", hex.EncodeToString(iv),
						"-provider", "default", "-provider", "legacy")
					got := make([]byte, len(ct))
					if mode == "cbc" {
						must[cipher.BlockMode](t)(legacy.NewCBCDecrypter(block, iv)).CryptBlocks(got, ct)
					} else {
						must[cipher.Stream](t)(legacy.NewCFBDecrypter(block, iv)).XORKeyStream(got, ct)
					}
					if len(ct) != len(plain) || !bytes.Equal(got, plain) {
						t.Fatalf("%s: plaintexts differ", mode)
					}
				}
			}
		})
	}
}

func TestDSA(t *testing.T) {
	for _, size := range []dsa.ParameterSizes{dsa.L1024N160, dsa.L2048N224, dsa.L2048N256} {
		var key dsa.PrivateKey
		if err := dsa.GenerateParameters(&key.Parameters, rand.Reader, size); err != nil {
			t.Fatal(err)
		}
		if err := dsa.GenerateKey(&key, rand.Reader); err != nil {
			t.Fatal(err)
		}
		for n := range 20 {
			digest := sha256.Sum256([]byte{byte(n)})
			// crypto/dsa leaves the truncation to the length of q to the caller.
			r, s, err := dsa.Sign(rand.Reader, &key, digest[:min(len(digest), key.Q.BitLen()/8)])
			if err != nil {
				t.Fatal(err)
			}
			if err := legacy.VerifyDSA(&key.PublicKey, digest[:], r, s); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A private key that ssh-keygen encrypted decrypts to matching check integers
// only under the key and IV that bcrypt_pbkdf gives.
func TestBcryptPBKDF(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not found")
	}
	for _, c := range []struct{ passphrase, rounds string }{
		{"correct horse", "1"}, {"x\x7f passphrase of some length, longer than a hash block of the derivation, and then some", "16"}, {"pässword", "24"},
	} {
		path := filepath.Join(t.TempDir(), "key")
		cmd := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-Z", "aes256-ctr", "-a", c.rounds, "-N", c.passphrase, "-f", path)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v: %s", err, out)
		}
		data := must[[]byte](t)(os.ReadFile(path))
		var b64 []byte
		for _, line := range bytes.Split(data, []byte("\n")) {
			if !bytes.HasPrefix(line, []byte("-----")) {
				b64 = append(b64, line...)
			}
		}
		raw := decodeBase64(t, b64)[len("openssh-key-v1\x00"):]
		next := func() []byte {
			n := binary.BigEndian.Uint32(raw)
			v := raw[4 : 4+n]
			raw = raw[4+n:]
			return v
		}
		cipherName, kdfName, options := next(), next(), next()
		if string(cipherName) != "aes256-ctr" || string(kdfName) != "bcrypt" {
			t.Fatalf("cipher %q, kdf %q", cipherName, kdfName)
		}
		salt := options[4 : 4+binary.BigEndian.Uint32(options)]
		rounds := binary.BigEndian.Uint32(options[4+len(salt):])
		raw = raw[4:] // the number of keys
		next()        // the public key
		secret := next()
		derived := must[[]byte](t)(bcryptpbkdf.Limits{}.Key([]byte(c.passphrase), salt, rounds, 48))
		block := must[cipher.Block](t)(aes.NewCipher(derived[:32]))
		cipher.NewCTR(block, derived[32:]).XORKeyStream(secret, secret)
		if !bytes.Equal(secret[:4], secret[4:8]) {
			t.Fatalf("%s rounds: check integers differ", c.rounds)
		}
	}
}

func decodeBase64(t *testing.T, b []byte) []byte {
	t.Helper()
	return must[[]byte](t)(base64.StdEncoding.DecodeString(string(b)))
}
