package cms_test

import (
	"bytes"
	"runtime"
	"testing"

	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/policy"
)

// The message of a one-call encryption is put together with lengths worked out
// beforehand, so it is checked as strict DER on both sides of every boundary of
// a length and of the padding.
func TestEncryptBytesLengths(t *testing.T) {
	key := recipientKey(t, "rsa")
	to := []cms.Recipient{{Certificate: key.Certificate}}
	attr := []cms.Attribute{{Type: []int{1, 2, 3, 4}, Values: [][]byte{{5, 0}}}}
	for _, cipher := range []policy.Algorithm{policy.AES256CBC, policy.AES256GCM} {
		for _, n := range []int{0, 1, 15, 16, 100, 127, 128, 200, 255, 256, 65535, 65536, 1<<17 + 3} {
			o := &cms.EncryptOptions{Cipher: cipher, UnprotectedAttributes: attr}
			if cipher == policy.AES256GCM {
				o.AuthAttributes = attr
			}
			content := bytes.Repeat([]byte{7}, n)
			msg, err := cms.EncryptBytes(content, to, o)
			if err != nil {
				t.Fatal(cipher, n, err)
			}
			if _, err := (der.Options{DER: true}).Decode(msg); err != nil {
				t.Fatal(cipher, n, err)
			}
			open(t, msg, content, key)
		}
	}
}

// EncryptBytes allocates the message once and not much beside it.
func TestEncryptBytesAllocation(t *testing.T) {
	key := recipientKey(t, "rsa")
	to := []cms.Recipient{{Certificate: key.Certificate}}
	content := make([]byte, 4<<20)
	for _, cipher := range []policy.Algorithm{policy.AES256CBC, policy.AES256GCM} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := cms.EncryptBytes(content, to, &cms.EncryptOptions{Cipher: cipher})
		runtime.ReadMemStats(&after)
		if n := after.TotalAlloc - before.TotalAlloc; err != nil || n > uint64(len(content)+len(content)/4+1<<20) {
			t.Error(cipher, n, err)
		}
	}
}
