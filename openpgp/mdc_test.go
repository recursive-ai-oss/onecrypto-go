package openpgp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"io"
	"testing"
	"testing/iotest"
)

// The growing buffers of version 1 data give the octets that one pass over the
// whole message gives, at every length and split around their sizes.
func TestMDCBuffers(t *testing.T) {
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	var lengths []int
	for _, edge := range []int{0, mdcMinBuffer - 40, mdcMinBuffer, 2 * mdcMinBuffer, mdcMaxBuffer - 40, mdcMaxBuffer, 2 * mdcMaxBuffer} {
		for d := -3; d <= 45; d += 3 {
			if edge+d >= 0 {
				lengths = append(lengths, edge+d)
			}
		}
	}
	prefix := bytes.Repeat([]byte{7}, aes.BlockSize)
	for _, n := range lengths {
		plain := make([]byte, n)
		if _, err := rand.Read(plain); err != nil {
			t.Fatal(err)
		}
		// The reference: prefix, text, trailer and digest in one piece.
		want := append(append(bytes.Clone(prefix), prefix[aes.BlockSize-2:]...), plain...)
		want = append(want, 0xd3, 0x14)
		sum := sha1.Sum(want)
		want = append(want, sum[:]...)
		//lint:ignore SA1019 OpenPGP defines its data in CFB mode
		cipher.NewCFBEncrypter(block, make([]byte, aes.BlockSize)).XORKeyStream(want, want)

		for _, step := range []int{n + 1, 7, mdcMinBuffer, 5000} {
			var out bytes.Buffer
			w, err := newMDCWriter(&out, block, bytes.NewReader(prefix))
			if err != nil {
				t.Fatal(err)
			}
			for rest := plain; len(rest) > 0; rest = rest[min(step, len(rest)):] {
				if _, err := w.Write(rest[:min(step, len(rest))]); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil || !bytes.Equal(out.Bytes(), want) {
				t.Fatalf("writing %d in steps of %d: %v", n, step, err)
			}
		}
		for i, wrap := range []func(io.Reader) io.Reader{
			func(r io.Reader) io.Reader { return r }, iotest.HalfReader, iotest.DataErrReader,
		} {
			//lint:ignore SA1019 OpenPGP defines its data in CFB mode
			src := &cfbReader{src: wrap(bytes.NewReader(want)), stream: cipher.NewCFBDecrypter(block, make([]byte, aes.BlockSize))}
			r, err := newMDCReader(src, aes.BlockSize)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("reading %d with reader %d: %v", n, i, err)
			}
		}
	}
}
