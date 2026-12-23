package pdf_test

import (
	"bytes"
	"context"
	"testing"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
	"recursiveai.org/go/onecrypto/policy"
)

func FuzzVerify(f *testing.F) {
	p := newParty(f)
	signed := p.sign(f, plain(), ades.LevelB, nil)
	f.Add(plain())
	f.Add(signed)
	long := p.sign(f, plain(), ades.LevelLTA, nil)
	f.Add(long)
	f.Add(update(signed, "/Info 4 0 R", map[int]string{4: stream("", "BT ET")}))
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := pdf.Verify(context.Background(), data, &pdf.VerifyOptions{VerifyOptions: p.trust})
		if res == nil {
			if err == nil {
				t.Fatal("neither result nor error")
			}
			return
		}
		// What passes covers only bytes the signer saw.
		for _, s := range res.Signatures {
			if s.Valid() && !s.DocumentTimestamp {
				if s.ByteRange[0] != 0 || s.RevisionEnd > int64(len(data)) || !bytes.HasPrefix(signed, data[:s.ByteRange[1]]) && !bytes.HasPrefix(long, data[:s.ByteRange[1]]) {
					t.Fatal("a signature passed over other bytes")
				}
			}
		}
	})
}

func FuzzPrepared(f *testing.F) {
	p := newParty(f)
	prepared, err := pdf.Prepare(context.Background(), plain(), p.signer, nil)
	if err != nil {
		f.Fatal(err)
	}
	state, err := prepared.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(state)
	f.Fuzz(func(t *testing.T, data []byte) {
		q, err := pdf.ParsePrepared(data, policy.Limits{})
		if err != nil {
			return
		}
		if _, err := q.MarshalBinary(); err != nil {
			t.Fatal(err)
		}
		q.ToBeSigned()
		q.Complete(plain(), []byte("signature"))
	})
}
