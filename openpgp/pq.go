package openpgp

// Post-quantum keys: the composites and SLH-DSA of RFC 9980, and the ML-KEM
// composites of LibrePGP (draft-koch-librepgp 14), which GnuPG calls Kyber.
// Where RFC 9980 joins two algorithms, the classical one comes first in keys,
// signatures and session key packets.

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha3"
	"io"
	"slices"
	"time"

	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/internal/keyapi"
	"recursiveai.org/go/onecrypto/mldsa"
	"recursiveai.org/go/onecrypto/mlkem"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/slhdsa"
	"recursiveai.org/go/onecrypto/x448"
)

// isPostQuantum reports whether the algorithm is one of RFC 9980.
func isPostQuantum(a packet.PublicKeyAlgorithm) bool {
	return a >= packet.MLDSA65Ed25519 && a <= packet.MLKEM1024X448
}

// versionFits applies RFC 9980 3.5: its algorithms belong to version 6 keys,
// except that ML-KEM-768+X25519 may also be a version 4 subkey.
func versionFits(a packet.PublicKeyAlgorithm, version uint8) bool {
	return version == 6 || a == packet.MLKEM768X25519 && version == 4
}

func mldsaParameters(a packet.PublicKeyAlgorithm) (params *mldsa.Parameters, edPublic, edSignature int) {
	if a == packet.MLDSA87Ed448 {
		return mldsa.MLDSA87(), ed448.PublicKeySize, ed448.SignatureSize
	}
	return mldsa.MLDSA65(), ed25519.PublicKeySize, ed25519.SignatureSize
}

func slhdsaSet(a packet.PublicKeyAlgorithm) slhdsa.ParameterSet {
	switch a {
	case packet.SLHDSASHAKE128f:
		return slhdsa.SHAKE_128f
	case packet.SLHDSASHAKE256s:
		return slhdsa.SHAKE_256s
	}
	return slhdsa.SHAKE_128s
}

// mlkemParameters returns the ML-KEM set of a composite and the size of its
// elliptic curve key.
func mlkemParameters(a packet.PublicKeyAlgorithm) (params *mlkem.Parameters, eccSize int) {
	if a == packet.MLKEM1024X448 {
		return mlkem.MLKEM1024(), x448.PublicKeySize
	}
	return mlkem.MLKEM768(), 32
}

// pqVerifyKey is a composite ML-DSA and EdDSA public key.
type pqVerifyKey struct {
	ed crypto.PublicKey // ed25519.PublicKey or ed448.PublicKey
	pq *mldsa.PublicKey
}

// Equal reports whether x is the same key.
func (k *pqVerifyKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(*pqVerifyKey)
	if !ok {
		return false
	}
	ed, ok := k.ed.(interface{ Equal(crypto.PublicKey) bool })
	return ok && ed.Equal(o.ed) && k.pq.Equal(o.pq)
}

// verify checks both signatures: the composite holds only when each does (RFC
// 9980 5.2.3).
func (k *pqVerifyKey) verify(digest, signature []byte) bool {
	var classical bool
	var n int
	switch ed := k.ed.(type) {
	case ed25519.PublicKey:
		n = ed25519.SignatureSize
		classical = len(signature) > n && ed25519.Verify(ed, digest, signature[:n])
	case ed448.PublicKey:
		n = ed448.SignatureSize
		classical = len(signature) > n && ed448.Verify(ed, digest, signature[:n])
	}
	return classical && mldsa.Verify(k.pq, digest, signature[n:], nil) == nil
}

// pqSigningKey is a composite ML-DSA and EdDSA private key.
type pqSigningKey struct {
	ed     crypto.Signer
	pq     *mldsa.PrivateKey
	public *pqVerifyKey
}

// Public returns the composite public key.
func (k *pqSigningKey) Public() crypto.PublicKey { return k.public }

// Sign signs the digest of an OpenPGP signature with both keys (RFC 9980
// 5.2.2).
func (k *pqSigningKey) Sign(random io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	classical, err := k.ed.Sign(random, digest, crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	quantum, err := k.pq.Sign(random, digest, nil)
	if err != nil {
		return nil, err
	}
	return append(classical, quantum...), nil
}

// kemPublicKey is a composite encryption key: RFC 9980's or LibrePGP's.
type kemPublicKey struct {
	ecc crypto.PublicKey
	// point is the elliptic curve key as the key combiner takes it.
	point []byte
	pq    *mlkem.EncapsulationKey
}

type kemPrivateKey struct {
	ecc   keyapi.KeyAgreer
	point []byte
	pq    *mlkem.DecapsulationKey
	// seed derives the stand-in session keys.
	seed []byte
}

// policyKey is the part of a key that the policy judges: of a composite, the
// post-quantum one, to which the classical key only adds.
func policyKey(pub crypto.PublicKey) crypto.PublicKey {
	switch k := pub.(type) {
	case *pqVerifyKey:
		return k.pq
	case *kemPublicKey:
		return k.pq
	}
	return pub
}

func checkKey(p *policy.Policy, pub crypto.PublicKey, use policy.Use, at time.Time) policy.Decision {
	return p.CheckKey(policyKey(pub), use, at)
}

// signingPublicKey converts the key material of a post-quantum signing key.
func signingPublicKey(k *packet.PublicKey) (crypto.PublicKey, error) {
	if !versionFits(k.Algorithm, k.Version) {
		return nil, unsupported("this algorithm in this key version")
	}
	bad := malformed("public key")
	if k.Algorithm == packet.MLDSA65Ed25519 || k.Algorithm == packet.MLDSA87Ed448 {
		params, n, _ := mldsaParameters(k.Algorithm)
		if len(k.Raw) <= n {
			return nil, bad
		}
		pq, err := mldsa.NewPublicKey(params, k.Raw[n:])
		if err != nil {
			return nil, bad
		}
		key := &pqVerifyKey{ed: ed25519.PublicKey(k.Raw[:n]), pq: pq}
		if n == ed448.PublicKeySize {
			key.ed = ed448.PublicKey(k.Raw[:n])
		}
		return key, nil
	}
	pub, err := slhdsa.NewPublicKey(slhdsaSet(k.Algorithm), k.Raw)
	if err != nil {
		return nil, bad
	}
	return pub, nil
}

// kyberCurve returns the OID under which ECDH keys name the curve of a
// LibrePGP ML-KEM key, which names Curve25519 as X25519 (RFC 8410).
func kyberCurve(oid []byte) []byte {
	if slices.Equal(oid, []byte{0x2b, 0x65, 0x6e}) {
		return oidCurve25519
	}
	return oid
}

func curvePublicKey(oid, point []byte) (crypto.PublicKey, error) {
	switch {
	case slices.Equal(oid, oidCurve25519):
		return ecdh.X25519().NewPublicKey(point)
	case slices.Equal(oid, oidX448):
		return x448.NewPublicKey(point)
	case brainpoolCurve(oid) != nil:
		return brainpool.NewPublicKey(brainpoolCurve(oid), point)
	}
	return nil, unsupported("this curve")
}

// nativePoint removes the 0x40 that may stand before a point of Curve25519 or
// X448, given by the OID of ECDH keys.
func nativePoint(curve, point []byte) []byte {
	switch {
	case slices.Equal(curve, oidCurve25519):
		return unprefixed(point, 32)
	case slices.Equal(curve, oidX448):
		return unprefixed(point, x448.PublicKeySize)
	}
	return point
}

// kyberShared is the elliptic curve secret as LibrePGP's key share takes it.
// draft-koch-librepgp 14.1.2 names the x-coordinate of the shared point of a
// Brainpool curve; GnuPG 2.5, which alone implements these keys, hashes the
// whole uncompressed point, and that is what is followed.
func kyberShared(curve []byte, priv keyapi.KeyAgreer, point []byte) ([]byte, error) {
	if brainpoolCurve(curve) == nil {
		return priv.SharedSecret(point)
	}
	return keyapi.SharedPoint(priv, point)
}

// kyberEncapsulate makes an ephemeral key on the recipient's curve and returns
// its public key and the secret it shares with the recipient.
func kyberEncapsulate(curve []byte, to *kemPublicKey, random io.Reader) (ephemeral, shared []byte, err error) {
	bp, ok := to.ecc.(*brainpool.PublicKey)
	if !ok {
		return ephemeralAgreement(to.ecc, random)
	}
	k, err := brainpool.GenerateKey(bp.Curve(), random)
	if err != nil {
		return nil, nil, err
	}
	if shared, err = kyberShared(curve, k, to.point); err != nil {
		return nil, nil, malformed("recipient's public key")
	}
	return k.PublicKey().Bytes(), shared, nil
}

// encapsulationKey converts the key material of a composite encryption key.
func encapsulationKey(k *packet.PublicKey) (*kemPublicKey, error) {
	bad := malformed("public key")
	var params *mlkem.Parameters
	var oid, point, quantum []byte
	if k.Algorithm == packet.Kyber {
		if k.Version != 4 && k.Version != 5 {
			return nil, unsupported("this algorithm in this key version")
		}
		if len(k.MPIs) != 1 {
			return nil, bad
		}
		oid, point, quantum = kyberCurve(k.Curve), k.MPIs[0].Bytes, k.KEM
		// GnuPG's combiner over the NIST curves cannot be had without
		// math/big on secrets, so those are not read.
		if !slices.Equal(oid, oidCurve25519) && !slices.Equal(oid, oidX448) && brainpoolCurve(oid) == nil {
			return nil, unsupported("this curve with ML-KEM")
		}
		point = nativePoint(oid, point)
		params = mlkem.MLKEM768()
		if len(quantum) == mlkem.MLKEM1024().EncapsulationKeySize() {
			params = mlkem.MLKEM1024()
		}
	} else {
		if !versionFits(k.Algorithm, k.Version) {
			return nil, unsupported("this algorithm in this key version")
		}
		var n int
		params, n = mlkemParameters(k.Algorithm)
		if len(k.Raw) <= n {
			return nil, bad
		}
		oid, point, quantum = oidCurve25519, k.Raw[:n], k.Raw[n:]
		if n == x448.PublicKeySize {
			oid = oidX448
		}
	}
	ecc, err := curvePublicKey(oid, point)
	if err != nil {
		return nil, err
	}
	pq, err := mlkem.NewEncapsulationKey(params, quantum)
	if err != nil {
		return nil, bad
	}
	return &kemPublicKey{ecc: ecc, point: point, pq: pq}, nil
}

// kmac256 is KMAC256 of SP 800-185 4 with a 256-bit result.
func kmac256(key, data []byte, custom string) []byte {
	const rate = 136
	h := sha3.NewCSHAKE256([]byte("KMAC"), []byte(custom))
	// bytepad(encode_string(key), rate); the key is shorter than 8192 bytes.
	bits := len(key) * 8
	head := []byte{1, rate, 2, byte(bits >> 8), byte(bits)}
	h.Write(head)
	h.Write(key)
	h.Write(make([]byte, (rate-(len(head)+len(key))%rate)%rate))
	h.Write(data)
	// right_encode(256)
	h.Write([]byte{1, 0, 2})
	out := make([]byte, 32)
	h.Read(out)
	return out
}

// compositeKEK combines the two shared secrets of RFC 9980 4.2.1.
func compositeKEK(a packet.PublicKeyAlgorithm, quantum, classical, ephemeral, recipient []byte) []byte {
	const domain = "OpenPGPCompositeKDFv1"
	h := sha3.New256()
	for _, b := range [][]byte{quantum, classical, ephemeral, recipient, {byte(a)}, []byte(domain), {byte(len(domain))}} {
		h.Write(b)
	}
	return h.Sum(nil)
}

// kyberKEK is the key derivation of draft-koch-librepgp 14.1.1 and 14.1.4.
// curve is the recipient's, by the OID of ECDH keys.
func kyberKEK(curve []byte, shared, ephemeral, recipient, quantum, ciphertext []byte, c packet.CipherAlgorithm, fingerprint []byte) []byte {
	// The digest of the key share follows the strength of the curve.
	var share []byte
	input := slices.Concat(shared, ephemeral, recipient)
	defer clear(input)
	if slices.Equal(curve, oidCurve25519) || slices.Equal(curve, oidBrainpoolP256) {
		s := sha3.Sum256(input)
		share = s[:]
	} else {
		s := sha3.Sum512(input)
		share = s[:]
	}
	defer clear(share)
	data := slices.Concat([]byte{0, 0, 0, 1}, share, ephemeral, quantum, ciphertext, []byte{byte(c)}, fingerprint)
	defer clear(data)
	return kmac256([]byte("OpenPGPCompositeKeyDerivationFunction"), data, "KDF")
}

// parseSigningKey builds a post-quantum signing key from the secret fields and
// checks it against the public key (RFC 9980 5.3.2.2 and 6.2.2.2).
func parseSigningKey(pub *packet.PublicKey, fields []byte) (any, error) {
	bad := malformed("secret key")
	mismatch := errs.New(errs.ErrFormat, "openpgp: the secret key does not belong to the public key")
	public, err := signingPublicKey(pub)
	if err != nil {
		return nil, err
	}
	want, ok := public.(*pqVerifyKey)
	if !ok {
		k, err := slhdsa.ParsePrivateKey(slhdsaSet(pub.Algorithm), slices.Clone(fields))
		if err != nil {
			return nil, bad
		}
		if !k.PublicKey().Equal(public) {
			return nil, mismatch
		}
		return k, nil
	}
	n := ed25519.SeedSize
	if pub.Algorithm == packet.MLDSA87Ed448 {
		n = ed448.SeedSize
	}
	if len(fields) != n+mldsa.SeedSize {
		return nil, bad
	}
	k := &pqSigningKey{public: want}
	if n == ed448.SeedSize {
		ed := ed448.NewKeyFromSeed(slices.Clone(fields[:n]))
		if !ed.Public().(ed448.PublicKey).Equal(want.ed) {
			return nil, mismatch
		}
		k.ed = ed
	} else {
		ed := ed25519.NewKeyFromSeed(fields[:n])
		if !ed.Public().(ed25519.PublicKey).Equal(want.ed) {
			return nil, mismatch
		}
		k.ed = ed
	}
	params, _, _ := mldsaParameters(pub.Algorithm)
	if k.pq, err = mldsa.NewPrivateKey(params, slices.Clone(fields[n:])); err != nil {
		return nil, bad
	}
	if !k.pq.PublicKey().Equal(want.pq) {
		return nil, mismatch
	}
	return k, nil
}

// parseDecapsulationKey builds a composite decryption key from the secret
// fields and checks it against the public key: RFC 9980 4.3.2.2 holds the two
// secrets at fixed sizes, the ML-KEM one as its seed; draft-koch-librepgp 5.6.7
// holds a counted ML-KEM decapsulation key after the scalar.
func parseDecapsulationKey(pub *packet.PublicKey, fields []byte) (*kemPrivateKey, error) {
	bad := malformed("secret key")
	public, err := encapsulationKey(pub)
	if err != nil {
		return nil, err
	}
	var classical any
	var quantum []byte
	out := &kemPrivateKey{point: public.point}
	if pub.Algorithm == packet.Kyber {
		_, rest, err := packet.ParseMPIs(fields, 1, policy.Limits{})
		if err != nil || len(rest) < 4 {
			return nil, bad
		}
		scalar := fields[:len(fields)-len(rest)]
		if n := uint32(rest[0])<<24 | uint32(rest[1])<<16 | uint32(rest[2])<<8 | uint32(rest[3]); int64(n) != int64(len(rest)-4) {
			return nil, bad
		}
		quantum = rest[4:]
		curve := kyberCurve(pub.Curve)
		point := public.point
		if slices.Equal(curve, oidCurve25519) {
			point = append([]byte{0x40}, point...)
		}
		classical, err = parsePrivate(&packet.PublicKey{Version: pub.Version, Algorithm: packet.ECDH, Curve: curve,
			MPIs: []packet.MPI{newMPI(point)}}, scalar)
		if err != nil {
			return nil, err
		}
		if out.pq, err = mlkem.NewDecapsulationKeyFromExpanded(public.pq.Parameters(), slices.Clone(quantum)); err != nil {
			return nil, bad
		}
	} else {
		params, n := mlkemParameters(pub.Algorithm)
		if len(fields) != n+64 {
			return nil, bad
		}
		alg := packet.X25519
		if n == x448.PublicKeySize {
			alg = packet.X448
		}
		classical, err = parsePrivate(&packet.PublicKey{Version: pub.Version, Algorithm: alg, Raw: public.point}, fields[:n])
		if err != nil {
			return nil, err
		}
		if out.pq, err = mlkem.NewDecapsulationKey(params, slices.Clone(fields[n:])); err != nil {
			return nil, bad
		}
	}
	if !out.pq.EncapsulationKey().Equal(public.pq) {
		return nil, errs.New(errs.ErrFormat, "openpgp: the secret key does not belong to the public key")
	}
	if out.ecc, err = keyapi.Agreer(classical); err != nil {
		return nil, err
	}
	// From the private key, so that every process that holds it answers alike.
	seed := sha3.Sum256(slices.Concat([]byte("openpgp composite"), fields))
	out.seed = seed[:]
	return out, nil
}

// gnupgCompositeFields reads the form in which GnuPG 2.5 exports the secret of
// a LibrePGP ML-KEM key, the canonical S-expression
//
//	(composite-key (private-key (ecc ... (d D))) (private-key (kyberN ... (s S) ...)))
//
// and returns the secret fields as draft-koch-librepgp 5.6.7 orders them.
func gnupgCompositeFields(pub *packet.PublicKey, data []byte) ([]byte, error) {
	bad := malformed("secret key")
	const maxDepth = 4
	var names [maxDepth + 1]string
	var position [maxDepth + 1]int
	var d, s []byte
	depth := 0
	for len(data) > 0 {
		switch c := data[0]; {
		case c == '(':
			if depth == maxDepth {
				return nil, bad
			}
			depth++
			names[depth], position[depth] = "", 0
			data = data[1:]
		case c == ')':
			if depth == 0 {
				return nil, bad
			}
			depth--
			data = data[1:]
			if depth == 0 && len(data) != 0 {
				return nil, bad
			}
		default:
			n, i := 0, 0
			for ; i < len(data) && i < 6 && data[i] >= '0' && data[i] <= '9'; i++ {
				n = n*10 + int(data[i]-'0')
			}
			if depth == 0 || i == 0 || i >= len(data) || data[i] != ':' || n > len(data)-i-1 {
				return nil, bad
			}
			atom := data[i+1 : i+1+n]
			data = data[i+1+n:]
			if position[depth]++; position[depth] == 1 {
				if n <= 32 {
					names[depth] = string(atom)
				}
			} else if depth == maxDepth && position[depth] == 2 && names[1] == "composite-key" && names[2] == "private-key" {
				switch {
				case names[3] == "ecc" && names[4] == "d" && d == nil:
					d = atom
				case (names[3] == "kyber768" || names[3] == "kyber1024") && names[4] == "s" && s == nil:
					s = atom
				}
			}
		}
	}
	if depth != 0 || len(d) == 0 || len(d) > 80 || len(s) == 0 {
		return nil, bad
	}
	var out []byte
	if slices.Equal(pub.Curve, oidX448) {
		// A little-endian scalar: its leading zeros count.
		out = append([]byte{byte(len(d) * 8 >> 8), byte(len(d) * 8)}, d...)
	} else {
		out = appendMPI(nil, d)
	}
	out = append(out, be32(uint32(len(s)))...)
	return append(out, s...), nil
}

// generatePostQuantum makes a key of one of the post-quantum types.
func generatePostQuantum(t KeyType, encrypt bool, random io.Reader) (*newKey, error) {
	seed := func(n int) ([]byte, error) {
		b := make([]byte, n)
		_, err := io.ReadFull(random, b)
		return b, err
	}
	if encrypt {
		a := packet.MLKEM768X25519
		switch t {
		case MLDSA87Ed448, SLHDSA256s, MLKEM1024X448:
			a = packet.MLKEM1024X448
		}
		var classical *newKey
		var err error
		if a == packet.MLKEM1024X448 {
			classical, err = generateMaterial(Curve448, true, random)
		} else {
			classical, err = generateMaterial(Curve25519, true, random)
		}
		if err != nil {
			return nil, err
		}
		defer clear(classical.fields)
		params, _ := mlkemParameters(a)
		s, err := seed(64)
		if err != nil {
			return nil, err
		}
		pq, err := mlkem.NewDecapsulationKey(params, s)
		if err != nil {
			return nil, err
		}
		return &newKey{
			public: packet.PublicKey{Algorithm: a, Raw: slices.Concat(classical.public.Raw, pq.EncapsulationKey().Bytes())},
			fields: slices.Concat(classical.fields, s),
		}, nil
	}
	var a packet.PublicKeyAlgorithm
	switch t {
	case MLDSA65Ed25519, MLDSA87Ed448:
		classicalType := Curve25519
		a = packet.MLDSA65Ed25519
		if t == MLDSA87Ed448 {
			classicalType, a = Curve448, packet.MLDSA87Ed448
		}
		classical, err := generateMaterial(classicalType, false, random)
		if err != nil {
			return nil, err
		}
		defer clear(classical.fields)
		params, _, _ := mldsaParameters(a)
		s, err := seed(mldsa.SeedSize)
		if err != nil {
			return nil, err
		}
		pq, err := mldsa.NewPrivateKey(params, s)
		if err != nil {
			return nil, err
		}
		public := &pqVerifyKey{ed: classical.signer.Public(), pq: pq.PublicKey()}
		return &newKey{
			public: packet.PublicKey{Algorithm: a, Raw: slices.Concat(classical.public.Raw, pq.PublicKey().Bytes())},
			fields: slices.Concat(classical.fields, s),
			signer: &pqSigningKey{ed: classical.signer, pq: pq, public: public},
		}, nil
	case SLHDSA128s:
		a = packet.SLHDSASHAKE128s
	case SLHDSA128f:
		a = packet.SLHDSASHAKE128f
	case SLHDSA256s:
		a = packet.SLHDSASHAKE256s
	default:
		return nil, errs.New(errs.ErrPolicy, "openpgp: an encryption key type cannot sign")
	}
	slhSeed := make([]byte, slhdsaSet(a).SeedSize())
	if random == nil {
		random = rand.Reader
	}
	if _, err := io.ReadFull(random, slhSeed); err != nil {
		return nil, err
	}
	k, err := slhdsa.NewPrivateKey(slhdsaSet(a), slhSeed)
	if err != nil {
		return nil, err
	}
	return &newKey{
		public: packet.PublicKey{Algorithm: a, Raw: k.PublicKey().Bytes()},
		fields: k.Bytes(),
		signer: k,
	}, nil
}
