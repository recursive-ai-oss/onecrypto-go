package bench

import (
	"crypto"
	"crypto/rand"
	"path/filepath"
	"testing"

	xmssmt "github.com/bwesterb/go-xmssmt"
	lmscommon "github.com/trailofbits/lms-go/lms/common"
	tlms "github.com/trailofbits/lms-go/lms/lms"

	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/xmss"
)

// Both sides have 1024 signatures to a key. Ours never goes back to a leaf, so
// a spent key is replaced, with the timer stopped.
const leaves = 1024

func signOurs(b *testing.B, name string, newKey func() crypto.Signer, msg []byte) {
	b.Run(name+"/"+ours, func(b *testing.B) {
		key, used := newKey(), 0
		b.ReportAllocs()
		for b.Loop() {
			if used == leaves {
				b.StopTimer()
				key, used = newKey(), 0
				b.StartTimer()
			}
			used++
			if _, err := key.Sign(nil, msg, nil); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// Both keys are LMS_SHA256_M32_H10 with LMOTS_SHA256_N32_W8 (RFC 8554). lms-go
// keeps no state outside the key, so ours runs without durable storage, and a
// copy of their unused key stands for theirs at its first leaf.
func newLMS() *lms.PrivateKey {
	params := lms.Params{Type: lms.SHA256_M32_H10, OTS: lms.SHA256_N32_W8}
	return must(lms.NewPrivateKey(params, data(32), data(16), lms.NewVolatileStore(0)))
}

func lmsSides() (mine *lms.PrivateKey, theirs tlms.LmsPrivateKey) {
	seed, id := data(32), data(16)
	mine = newLMS()
	theirs = must(tlms.NewPrivateKeyFromSeed(lmscommon.LMS_SHA256_M32_H10, lmscommon.LMOTS_SHA256_N32_W8, lmscommon.ID(id), seed))
	return mine, theirs
}

func theirLMSSign(key tlms.LmsPrivateKey, msg []byte) ([]byte, error) {
	sig, err := key.Sign(msg, rand.Reader)
	if err != nil {
		return nil, err
	}
	return sig.ToBytes()
}

func theirLMSVerify(public, msg, signature []byte) error {
	key, err := tlms.LmsPublicKeyFromBytes(public)
	if err != nil {
		return err
	}
	sig, err := tlms.LmsSignatureFromBytes(signature)
	if err != nil {
		return err
	}
	return accepted(key.Verify(msg, sig))
}

func TestLMS(t *testing.T) {
	msg := data(256)
	mine, theirs := lmsSides()
	theirPublic := theirs.Public()
	same(t, "public key", mine.PublicKey(), theirPublic.ToBytes())
	sig, err := mine.Sign(nil, msg, nil)
	ok(t, "our sign", err)
	ok(t, "their verify of ours", theirLMSVerify(mine.PublicKey(), msg, sig))
	sig, err = theirLMSSign(theirs, msg)
	ok(t, "their sign", err)
	ok(t, "our verify of theirs", lms.Verify(mine.PublicKey(), msg, sig))
}

func BenchmarkLMS(b *testing.B) {
	msg := data(256)
	mine, theirs := lmsSides()
	public := mine.PublicKey()
	sig := must(mine.Sign(nil, msg, nil))
	signOurs(b, "sign-h10-w8", func() crypto.Signer { return newLMS() }, msg)
	versus(b, "sign-h10-w8", 0,
		side{"lmsgo", func() error { _, err := theirLMSSign(theirs, msg); return err }},
	)
	// Both start from the encoded public key and signature.
	versus(b, "verify-h10-w8", 0,
		side{ours, func() error { return lms.Verify(public, msg, sig) }},
		side{"lmsgo", func() error { return theirLMSVerify(public, msg, sig) }},
	)
}

// Both keys are XMSS-SHA2_10_256 (RFC 8391). go-xmssmt signs only with a key
// held in a file, and records each use there; ours signs here with a store in
// memory. The signing row is therefore not like for like by one durable write.
func newXMSS() *xmss.PrivateKey {
	return must(xmss.GenerateKey(nil, xmss.SHA2_10_256, lms.NewVolatileStore(0)))
}

func xmssSides(tb testing.TB) (mine *xmss.PrivateKey, theirs *xmssmt.PrivateKey, theirPublic *xmssmt.PublicKey) {
	mine = newXMSS()
	theirs, theirPublic, err := xmssmt.NewContextFromName("XMSS-SHA2_10_256").GenerateKeyPair(filepath.Join(tb.TempDir(), "key"))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { theirs.Close() })
	return mine, theirs, theirPublic
}

func theirXMSSSign(key *xmssmt.PrivateKey, msg []byte) ([]byte, error) {
	key.DangerousSetSeqNo(0)
	sig, err := key.Sign(msg)
	if err != nil {
		return nil, err
	}
	return sig.MarshalBinary()
}

// go-xmssmt writes the RFC 8391 structures with a description of the parameter
// set in place of the algorithm identifier: the first four octets of a public
// key, and four octets before a signature.
func theirEncoding(tb testing.TB, public *xmssmt.PublicKey) []byte {
	encoded, err := public.MarshalBinary()
	if err != nil {
		tb.Fatal(err)
	}
	return encoded[:4:4]
}

func theirXMSSVerify(public *xmssmt.PublicKey, msg, signature []byte) error {
	var sig xmssmt.Signature
	if err := sig.UnmarshalBinary(signature); err != nil {
		return err
	}
	valid, err := public.Verify(&sig, msg)
	if err != nil {
		return err
	}
	return accepted(valid)
}

func TestXMSS(t *testing.T) {
	msg := data(256)
	mine, theirs, theirPublic := xmssSides(t)
	prefix := theirEncoding(t, theirPublic)
	sig, err := mine.Sign(nil, msg, nil)
	ok(t, "our sign", err)
	var public xmssmt.PublicKey
	ok(t, "their reading of our key", public.UnmarshalBinary(append(prefix, mine.PublicKey()[4:]...)))
	ok(t, "their verify of ours", theirXMSSVerify(&public, msg, append(prefix, sig...)))
	sig, err = theirXMSSSign(theirs, msg)
	ok(t, "their sign", err)
	encoded, err := theirPublic.MarshalBinary()
	ok(t, "their public key", err)
	rfc := append(append([]byte{}, mine.PublicKey()[:4]...), encoded[4:]...)
	ok(t, "our verify of theirs", xmss.Verify(rfc, msg, sig[4:]))
}

func BenchmarkXMSS(b *testing.B) {
	msg := data(256)
	mine, theirs, theirPublic := xmssSides(b)
	public := mine.PublicKey()
	prefix := theirEncoding(b, theirPublic)
	var translated xmssmt.PublicKey
	check(translated.UnmarshalBinary(append(prefix, public[4:]...)))
	sig := must(mine.Sign(nil, msg, nil))
	theirForm := append(prefix, sig...)
	signOurs(b, "sign-h10", func() crypto.Signer { return newXMSS() }, msg)
	versus(b, "sign-h10", 0,
		side{"xmssmt", func() error { _, err := theirXMSSSign(theirs, msg); return err }},
	)
	versus(b, "verify-h10", 0,
		side{ours, func() error { return xmss.Verify(public, msg, sig) }},
		side{"xmssmt", func() error { return theirXMSSVerify(&translated, msg, theirForm) }},
	)
}
