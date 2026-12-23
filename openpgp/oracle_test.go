package openpgp

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"
	"testing"

	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

func mpiOf(n *big.Int) packet.MPI { return packet.MPI{Bits: uint16(n.BitLen()), Bytes: n.Bytes()} }

// rsaSecretKey is a bare version 4 RSA secret key, which is all decryption
// needs.
func rsaSecretKey(t testing.TB) (Keyring, *rsa.PrivateKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p, q := priv.Primes[0], priv.Primes[1]
	if p.Cmp(q) > 0 {
		p, q = q, p
	}
	var fields []byte
	for _, n := range []*big.Int{priv.D, p, q, new(big.Int).ModInverse(p, q)} {
		m := mpiOf(n)
		fields = append(append(fields, byte(m.Bits>>8), byte(m.Bits)), m.Bytes...)
	}
	sum := checksum(fields)
	b, err := packet.AppendPacket(nil, &packet.SecretKey{
		PublicKey: packet.PublicKey{
			Version: 4, Created: 1, Algorithm: packet.RSA,
			MPIs: []packet.MPI{mpiOf(priv.N), mpiOf(big.NewInt(int64(priv.E)))},
		},
		Data: append(fields, byte(sum>>8), byte(sum)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ring, err := ParseCertificates(b, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return ring, priv
}

// A sender of crafted RSA values must not learn which are well padded from
// what repeating a message, or adding packets to it, does.
func TestBadRSASessionKeyIsDeterministic(t *testing.T) {
	ring, priv := rsaSecretKey(t)
	id := ring[0].Primary.KeyID()
	// A value below the modulus that decrypts to no PKCS #1 padding.
	pkesk := func(seed byte) []byte {
		c := bytes.Repeat([]byte{seed}, priv.Size())
		c[0] = 1
		m := mpiOf(new(big.Int).SetBytes(c))
		b, err := packet.AppendPacket(nil, &packet.PublicKeySessionKey{
			Version: 3, KeyID: id, Algorithm: packet.RSA,
			Fields: append([]byte{byte(m.Bits >> 8), byte(m.Bits)}, m.Bytes...),
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// Version 1 integrity protected data of octets that mean nothing.
	data := append([]byte{0xd2, 101, 1}, bytes.Repeat([]byte{0x5a}, 100)...)
	msg := func(keys ...[]byte) []byte { return append(bytes.Join(keys, nil), data...) }
	session := func(m []byte) *SessionKey {
		k, err := DecryptSessionKey(bytes.NewReader(m), ring, nil)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	first := session(msg(pkesk(2)))
	if again := session(msg(pkesk(2))); !bytes.Equal(first.Key, again.Key) || first.Cipher != again.Cipher {
		t.Fatal("the stand-in session key changes from call to call")
	}
	if other := session(msg(pkesk(3))); bytes.Equal(first.Key, other.Key) {
		t.Fatal("two encrypted keys share a stand-in session key")
	}
	// The same integer written another way, with a leading zero octet or with
	// a larger bit count, is the same to the private key and to the stand-in.
	integers := func(bits int, value []byte) []byte {
		b, err := packet.AppendPacket(nil, &packet.PublicKeySessionKey{
			Version: 3, KeyID: id, Algorithm: packet.RSA,
			Fields: append([]byte{byte(bits >> 8), byte(bits)}, value...),
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	c := bytes.Repeat([]byte{2}, priv.Size())
	c[0] = 1
	for name, packets := range map[string][]byte{
		"leading zero": integers(8*len(c)+1, append([]byte{0}, c...)),
		"bit count":    integers(8*len(c), c),
	} {
		if k := session(msg(packets)); !bytes.Equal(k.Key, first.Key) {
			t.Error(name, "changes the stand-in")
		}
	}
	// Another packet after or before does not give the target another key to
	// be told apart by.
	if k := session(msg(pkesk(2), pkesk(3))); !bytes.Equal(k.Key, first.Key) {
		t.Fatal("a packet added after changed the choice")
	}
	// A key held elsewhere: the stand-in still needs a secret.
	external := &DecryptOptions{External: []DecryptionKey{{Subkey: ring[0].Primary, Decrypter: priv}}}
	held := func() []byte {
		k, err := DecryptSessionKey(bytes.NewReader(msg(pkesk(2))), nil, external)
		if err != nil {
			t.Fatal(err)
		}
		return k.Key
	}
	public, err := hkdfKey(sha256.New, nil, nil, append(append([]byte("openpgp stand-in session key"),
		byte(len(ring[0].Fingerprint()))), append(ring[0].Fingerprint(), c...)...), 32)
	if err != nil {
		t.Fatal(err)
	}
	if k := held(); bytes.Equal(k, public) || !bytes.Equal(k, held()) {
		t.Fatal("external key: the stand-in can be computed from the message, or changes")
	}
	var out1, out2 bytes.Buffer
	_, err1 := Decrypt(&out1, bytes.NewReader(msg(pkesk(2))), ring, nil)
	_, err2 := Decrypt(&out2, bytes.NewReader(msg(pkesk(2))), ring, nil)
	if err1 == nil || err2 == nil || err1.Error() != err2.Error() || !bytes.Equal(out1.Bytes(), out2.Bytes()) {
		t.Fatalf("repeated message: %v, %v, %x, %x", err1, err2, out1.Bytes(), out2.Bytes())
	}
}
