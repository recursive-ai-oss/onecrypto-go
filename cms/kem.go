package cms

// Recipients of a key encapsulation mechanism: KEMRecipientInfo (RFC 9629)
// with ML-KEM (RFC 9936) and composite ML-KEM
// (draft-ietf-lamps-cms-composite-kem).

import (
	"crypto"
	"crypto/hkdf"
	"encoding/asn1"

	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/internal/pqkey"
	"recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
)

// The HKDF identifiers of RFC 8619.
var kemKDFs = []struct {
	oid  asn1.ObjectIdentifier
	hash crypto.Hash
}{
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 28}, crypto.SHA256},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 29}, crypto.SHA384},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 30}, crypto.SHA512},
}

// kemAlgorithm returns the algorithm of a key encapsulation key, and nil for
// any other key.
func kemAlgorithm(pub crypto.PublicKey) *pqkey.Algorithm {
	if a, _, ok := pqkey.Encode(pub); ok && !a.Signs {
		return a
	}
	return nil
}

// kemEntry is what a KEMRecipientInfo has beyond the common fields.
type kemEntry struct {
	ciphertext []byte
	kdf        pkix.AlgorithmIdentifier
	kekLength  int
	// wrap is the key wrap identifier as received, which goes into the key
	// derivation.
	wrap   []byte
	wrapID pkix.AlgorithmIdentifier
}

// keyEncapsulation reads the KEMRecipientInfo inside an OtherRecipientInfo
// (RFC 9629 3).
func (ri *RecipientInfo) keyEncapsulation(e der.Element) error {
	const what = "KEM recipient"
	f, err := universalSequence(e, 8, 9, what)
	if err != nil {
		return err
	}
	if ri.Version, err = versionOf(f[0], what); err != nil {
		return err
	}
	id, err := recipientID(f[1])
	if err != nil {
		return err
	}
	ri.IDs = []RecipientID{id}
	k := &kemEntry{}
	if ri.KeyEncryptionAlgorithm, err = pkix.ParseAlgorithmIdentifier(f[2]); err != nil {
		return err
	}
	if k.ciphertext, err = octetsOf(f[3], what); err != nil {
		return err
	}
	if k.kdf, err = pkix.ParseAlgorithmIdentifier(f[4]); err != nil {
		return err
	}
	n, err := f[5].Int64()
	if err != nil || !f[5].IsUniversal(der.TagInteger) || n < 1 || n > 65535 {
		return malformed(what + ": kekLength")
	}
	k.kekLength = int(n)
	rest := f[6:]
	if len(rest) == 3 {
		// ukm [0] EXPLICIT UserKeyingMaterial OPTIONAL.
		if !rest[0].IsContext(0) {
			return malformed(what)
		}
		inner, err := rest[0].Explicit()
		if err != nil {
			return malformed(what)
		}
		if ri.ukm, err = octetsOf(inner, what); err != nil {
			return err
		}
		if ri.ukm == nil {
			ri.ukm = []byte{}
		}
		rest = rest[1:]
	}
	k.wrap = rest[0].Raw
	if k.wrapID, err = pkix.ParseAlgorithmIdentifier(rest[0]); err != nil {
		return err
	}
	encrypted, err := octetsOf(rest[1], "encrypted key")
	if err != nil {
		return err
	}
	ri.EncryptedKeys, ri.kem = [][]byte{encrypted}, k
	return nil
}

// kemKEK derives the key-encryption key (RFC 9629 5): HKDF without salt over
// CMSORIforKEMOtherInfo.
func kemKEK(h crypto.Hash, shared, wrap, ukm []byte, n int) ([]byte, error) {
	var b der.Builder
	b.Sequence(func(b *der.Builder) {
		b.Raw(wrap)
		b.Int64(int64(n))
		if ukm != nil {
			b.Explicit(0, func(b *der.Builder) { b.OctetString(ukm) })
		}
	})
	info, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	return hkdf.Key(h.New, shared, nil, string(info), n)
}

// encapsulated recovers the content key from a KEM recipient. A ciphertext
// that does not fit, or does not decapsulate, fails like a wrong key.
func (d *decryption) encapsulated(m matched, ri *RecipientInfo, keyLen int) ([]byte, bool, error) {
	var hash crypto.Hash
	for _, k := range kemKDFs {
		if k.oid.Equal(ri.kem.kdf.Algorithm) && ri.kem.kdf.HasNullOrNoParameters() {
			hash = k.hash
		}
	}
	if hash == 0 {
		return nil, false, unsupported("KEM key derivation " + ri.kem.kdf.Algorithm.String())
	}
	if err := d.allow(hashAlgorithm(hash)); err != nil {
		return nil, false, err
	}
	w, err := d.wrapAlgorithm(ri.kem.wrapID)
	if err != nil {
		return nil, false, err
	}
	// RFC 9629 3: kekLength is that of the wrapping algorithm.
	if w.keyLen != ri.kem.kekLength {
		return nil, false, malformed("KEM recipient: kekLength does not fit the key wrap")
	}
	if err := d.judge(d.policy.CheckKey(m.agreer.Public(), policy.UseDecrypt, d.opts.Time)); err != nil {
		return nil, false, err
	}
	a := kemAlgorithm(m.agreer.Public())
	if a == nil || !a.OID.Equal(ri.KeyEncryptionAlgorithm.Algorithm) || ri.KeyEncryptionAlgorithm.Parameters != nil {
		return nil, false, nil
	}
	shared, err := m.agreer.SharedSecret(ri.kem.ciphertext)
	if err := unavailable(err); err != nil {
		return nil, false, err
	}
	good := err == nil
	if !good {
		if shared, err = random(32); err != nil {
			return nil, false, err
		}
	}
	defer clear(shared)
	kek, err := kemKEK(hash, shared, ri.kem.wrap, ri.ukm, w.keyLen)
	if err != nil {
		return nil, false, err
	}
	defer clear(kek)
	cek, unwrapped := d.unwrapKey(w, kek, ri.EncryptedKeys[0], keyLen)
	return cek, good && unwrapped, nil
}

// kemRecipient writes an OtherRecipientInfo holding a KEMRecipientInfo, with
// HKDF and AES-256 key wrap. The hash is SHA-256, as strong as each parameter
// set (RFC 9936 2.2), but for ML-KEM-1024 SHA-384, which CNSA 2.0 requires.
func (e *encryption) kemRecipient(b *der.Builder, r *Recipient, a *pqkey.Algorithm, shared, ciphertext, key, ski []byte, issuerAndSerial func(*der.Builder)) error {
	defer clear(shared)
	kdf := kemKDFs[0]
	if a.Params == mlkem.MLKEM1024() {
		kdf = kemKDFs[1]
	}
	if err := e.allow(hashAlgorithm(kdf.hash)); err != nil {
		return err
	}
	w, ok := wrapFor(32, false)
	if !ok {
		return unsupported("key wrap")
	}
	var id der.Builder
	id.Sequence(func(b *der.Builder) { b.OID(w.oid) })
	wrap, err := id.Bytes()
	if err != nil {
		return err
	}
	kek, err := kemKEK(kdf.hash, shared, wrap, nil, w.keyLen)
	if err != nil {
		return err
	}
	defer clear(kek)
	wrapped, err := wrapAES(kek, key, false)
	if err != nil {
		return err
	}
	b.Constructed(der.ClassContext, 4, func(b *der.Builder) {
		b.OID(oidORIKEM)
		b.Sequence(func(b *der.Builder) {
			b.Int64(0)
			if r.SubjectKeyID {
				b.Primitive(der.ClassContext, 0, ski)
			} else {
				issuerAndSerial(b)
			}
			b.Sequence(func(b *der.Builder) { b.OID(a.OID) })
			b.OctetString(ciphertext)
			b.Sequence(func(b *der.Builder) { b.OID(kdf.oid) })
			b.Int64(int64(w.keyLen))
			b.Raw(wrap)
			b.OctetString(wrapped)
		})
	})
	return nil
}
