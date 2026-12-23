package openpgp

// Generating keys and certificates.

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"io"
	"slices"

	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/slhdsa"
	"recursiveai.org/go/onecrypto/x448"
)

// newKey is a key being made: the public packet and the secret fields.
type newKey struct {
	public packet.PublicKey
	fields []byte // nil for a key held elsewhere
	signer crypto.Signer
}

func ecdhPoint(curve, hash, cipher byte, oid, point []byte) packet.PublicKey {
	return packet.PublicKey{Algorithm: packet.ECDH, Curve: oid, MPIs: []packet.MPI{newMPI(point)}, KDF: []byte{1, hash, cipher}}
}

// generateMaterial makes a signing or an encryption key of the type.
func generateMaterial(t KeyType, encrypt bool, random io.Reader) (*newKey, error) {
	k := &newKey{}
	switch t {
	case MLDSA65Ed25519, MLDSA87Ed448, SLHDSA128s, SLHDSA128f, SLHDSA256s, MLKEM768X25519, MLKEM1024X448:
		return generatePostQuantum(t, encrypt, random)
	case Curve25519, Curve25519Legacy:
		legacy := t == Curve25519Legacy
		if encrypt {
			priv, err := ecdh.X25519().GenerateKey(random)
			if err != nil {
				return nil, err
			}
			if !legacy {
				k.public = packet.PublicKey{Algorithm: packet.X25519, Raw: priv.PublicKey().Bytes()}
				k.fields = priv.Bytes()
				return k, nil
			}
			// RFC 9580 5.5.5.6.1: the clamped scalar, big-endian.
			d := priv.Bytes()
			defer clear(d)
			d[0] &= 248
			d[31] = d[31]&127 | 64
			slices.Reverse(d)
			k.public = ecdhPoint(0, byte(packet.SHA256), byte(packet.AES128), oidCurve25519,
				append([]byte{0x40}, priv.PublicKey().Bytes()...))
			k.fields = appendMPI(nil, d)
			return k, nil
		}
		pub, priv, err := ed25519.GenerateKey(random)
		if err != nil {
			return nil, err
		}
		k.signer = priv
		if legacy {
			k.public = packet.PublicKey{Algorithm: packet.EdDSALegacy, Curve: oidEd25519,
				MPIs: []packet.MPI{newMPI(append([]byte{0x40}, pub...))}}
			k.fields = appendMPI(nil, priv.Seed())
			return k, nil
		}
		k.public = packet.PublicKey{Algorithm: packet.Ed25519, Raw: pub}
		k.fields = priv.Seed()
		return k, nil
	case Curve448:
		if encrypt {
			priv, err := x448.GenerateKey(random)
			if err != nil {
				return nil, err
			}
			k.public = packet.PublicKey{Algorithm: packet.X448, Raw: priv.PublicKey().Bytes()}
			k.fields = priv.Bytes()
			return k, nil
		}
		pub, priv, err := ed448.GenerateKey(random)
		if err != nil {
			return nil, err
		}
		k.signer, k.public = priv, packet.PublicKey{Algorithm: packet.Ed448, Raw: pub}
		k.fields = priv.Seed()
		return k, nil
	case RSA3072, RSA4096:
		bits := 3072
		if t == RSA4096 {
			bits = 4096
		}
		priv, err := rsa.GenerateKey(random, bits)
		if err != nil {
			return nil, err
		}
		// RFC 9580 5.5.5.1 wants p < q and u = 1/p mod q, which is the
		// coefficient crypto/rsa computes with the primes the other way round.
		if priv.Primes[1].Cmp(priv.Primes[0]) > 0 {
			priv.Primes[0], priv.Primes[1] = priv.Primes[1], priv.Primes[0]
			priv.Precomputed = rsa.PrecomputedValues{}
			priv.Precompute()
		}
		k.signer = priv
		k.public = packet.PublicKey{Algorithm: packet.RSA, MPIs: rsaMPIs(&priv.PublicKey)}
		for _, n := range [][]byte{priv.D.Bytes(), priv.Primes[1].Bytes(), priv.Primes[0].Bytes(), priv.Precomputed.Qinv.Bytes()} {
			k.fields = appendMPI(k.fields, n)
		}
		return k, nil
	case NISTP256, NISTP384, NISTP521:
		curve, exchange, oid := elliptic.P256(), ecdh.P256(), oidP256
		hash, cipher := packet.SHA256, packet.AES128
		switch t {
		case NISTP384:
			curve, exchange, oid = elliptic.P384(), ecdh.P384(), oidP384
			hash, cipher = packet.SHA384, packet.AES192
		case NISTP521:
			curve, exchange, oid = elliptic.P521(), ecdh.P521(), oidP521
			hash, cipher = packet.SHA512, packet.AES256
		}
		if encrypt {
			priv, err := exchange.GenerateKey(random)
			if err != nil {
				return nil, err
			}
			k.public = ecdhPoint(0, byte(hash), byte(cipher), oid, priv.PublicKey().Bytes())
			k.fields = appendMPI(nil, priv.Bytes())
			return k, nil
		}
		priv, err := ecdsa.GenerateKey(curve, random)
		if err != nil {
			return nil, err
		}
		d, err := priv.ECDH()
		if err != nil {
			return nil, err
		}
		k.signer = priv
		k.public = packet.PublicKey{Algorithm: packet.ECDSA, Curve: oid, MPIs: []packet.MPI{newMPI(d.PublicKey().Bytes())}}
		k.fields = appendMPI(nil, d.Bytes())
		return k, nil
	}
	return nil, unsupported("this key type")
}

func rsaMPIs(k *rsa.PublicKey) []packet.MPI {
	return []packet.MPI{newMPI(k.N.Bytes()), newMPI(be32(uint32(k.E)))}
}

// externalMaterial describes a key held elsewhere.
func externalMaterial(signer crypto.Signer, version uint8) (*newKey, error) {
	k := &newKey{signer: signer}
	switch pub := signer.Public().(type) {
	case *rsa.PublicKey:
		k.public = packet.PublicKey{Algorithm: packet.RSA, MPIs: rsaMPIs(pub)}
	case *ecdsa.PublicKey:
		e, err := pub.ECDH()
		if err != nil {
			return nil, unsupported("this curve")
		}
		oid := oidP256
		switch pub.Curve {
		case elliptic.P256():
		case elliptic.P384():
			oid = oidP384
		case elliptic.P521():
			oid = oidP521
		default:
			return nil, unsupported("this curve")
		}
		k.public = packet.PublicKey{Algorithm: packet.ECDSA, Curve: oid, MPIs: []packet.MPI{newMPI(e.Bytes())}}
	case ed25519.PublicKey:
		k.public = packet.PublicKey{Algorithm: packet.Ed25519, Raw: pub}
		if version == 4 {
			k.public = packet.PublicKey{Algorithm: packet.EdDSALegacy, Curve: oidEd25519,
				MPIs: []packet.MPI{newMPI(append([]byte{0x40}, pub...))}}
		}
	case ed448.PublicKey:
		k.public = packet.PublicKey{Algorithm: packet.Ed448, Raw: pub}
	case *slhdsa.PublicKey:
		a := packet.SLHDSASHAKE128s
		switch pub.ParameterSet() {
		case slhdsa.SHAKE_128s:
		case slhdsa.SHAKE_128f:
			a = packet.SLHDSASHAKE128f
		case slhdsa.SHAKE_256s:
			a = packet.SLHDSASHAKE256s
		default:
			return nil, unsupported("this SLH-DSA parameter set")
		}
		k.public = packet.PublicKey{Algorithm: a, Raw: pub.Bytes()}
	default:
		return nil, unsupported("this key held elsewhere")
	}
	return k, nil
}

// packetFor completes the key and returns its packet, secret when the secret
// fields are at hand.
func (k *newKey) packetFor(version uint8, subkey bool, created uint32, passphrase []byte, random io.Reader) (packet.Packet, *packet.PublicKey, error) {
	k.public.Version, k.public.Subkey, k.public.Created = version, subkey, created
	if isPostQuantum(k.public.Algorithm) && !versionFits(k.public.Algorithm, version) {
		return nil, nil, unsupported("this algorithm in a key of this version")
	}
	if k.fields == nil {
		return &k.public, &k.public, nil
	}
	defer clear(k.fields)
	s := &packet.SecretKey{PublicKey: k.public}
	if err := lockSecret(s, k.fields, passphrase, random); err != nil {
		return nil, nil, err
	}
	return s, &s.PublicKey, nil
}

// The preferences of new certificates, best first.
var (
	preferredHashes      = []byte{byte(packet.SHA512), byte(packet.SHA384), byte(packet.SHA256)}
	preferredCiphers     = []byte{byte(packet.AES256), byte(packet.AES128)}
	preferredCompression = []byte{byte(packet.ZLIB), byte(packet.ZIP), byte(packet.Uncompressed)}
	preferredSuites      = []byte{byte(packet.AES256), byte(packet.OCB), byte(packet.AES128), byte(packet.OCB)}
)

// usageFlags is the key flags octet of a usage (RFC 9580 5.2.3.29).
func usageFlags(u Usage) byte {
	var f byte
	for _, m := range []struct {
		u Usage
		f byte
	}{{UsageCertify, 0x01}, {UsageSign, 0x02}, {UsageEncryptCommunications, 0x04}, {UsageEncryptStorage, 0x08}, {UsageAuthenticate, 0x20}} {
		if u&m.u != 0 {
			f |= m.f
		}
	}
	return f
}

func subpacket(t packet.SubpacketType, critical bool, data ...byte) packet.Subpacket {
	return packet.Subpacket{Type: t, Critical: critical, Data: data}
}

// describing are the subpackets of the self-signatures that describe a new
// certificate (RFC 9580 5.2.3.10).
func describing(usage Usage, lifetime uint32, aead bool) []packet.Subpacket {
	features := byte(0x01)
	if aead {
		features |= 0x08
	}
	out := []packet.Subpacket{
		subpacket(packet.SubKeyFlags, true, usageFlags(usage)),
		subpacket(packet.SubPreferredSymmetric, false, preferredCiphers...),
		subpacket(packet.SubPreferredHash, false, preferredHashes...),
		subpacket(packet.SubPreferredCompression, false, preferredCompression...),
		subpacket(packet.SubKeyServerPreferences, false, 0x80),
		subpacket(packet.SubFeatures, false, features),
	}
	if aead {
		out = append(out, subpacket(packet.SubPreferredAEADSuites, false, preferredSuites...))
	}
	if lifetime != 0 {
		out = append(out, subpacket(packet.SubKeyExpirationTime, true, be32(lifetime)...))
	}
	return out
}

// Generate makes a new certificate with secret keys: a certifying and signing
// primary key and, unless GenerateOptions says otherwise, an encryption
// subkey.
//
// With GenerateOptions.PrimaryKey it instead makes a certificate, without
// secret data, for a key held elsewhere.
func Generate(opts *GenerateOptions) (*Certificate, error) {
	var o GenerateOptions
	if opts != nil {
		o = *opts
	}
	edit := editDefaults(&EditOptions{Time: o.Time, Policy: o.Policy, Rand: o.Rand})
	version := uint8(4)
	switch o.Version {
	case 0:
		if o.PrimaryKey == nil && o.Type >= MLDSA65Ed25519 {
			version = 6
		}
	case 4:
	case 6:
		version = 6
	default:
		return nil, unsupported("generating keys of this version")
	}
	// RFC 9580 10.1: only a version 6 key can do without a user ID.
	if len(o.UserIDs) == 0 && version == 4 {
		return nil, malformed("call: no user ID")
	}
	if len(o.UserIDs) > maxUserIDs {
		return nil, limited("user ID count")
	}
	for i, id := range o.UserIDs {
		if id == "" || slices.Contains(o.UserIDs[:i], id) {
			return nil, malformed("call: an empty or repeated user ID")
		}
	}
	created := edit.Time.Unix()
	if created < 0 || created > 1<<32-1 {
		return nil, malformed("call: the time cannot be written")
	}
	lifetime, err := lifetimeOf(o.Lifetime)
	if err != nil {
		return nil, err
	}
	if o.Passphrase != nil && len(o.Passphrase) == 0 {
		return nil, errs.New(errs.ErrPassphrase, "openpgp: an empty passphrase protects nothing; pass nil for no protection")
	}

	usage := o.Usage
	var primary *newKey
	if o.PrimaryKey != nil {
		if primary, err = externalMaterial(o.PrimaryKey, version); err != nil {
			return nil, err
		}
	} else {
		if primary, err = generateMaterial(o.Type, false, edit.Rand); err != nil {
			return nil, err
		}
		usage |= UsageSign
	}
	usage |= UsageCertify
	first, public, err := primary.packetFor(version, false, uint32(created), o.Passphrase, edit.Rand)
	if err != nil {
		return nil, err
	}
	if _, err := writableKey(public, edit.Policy, edit.Time); err != nil {
		// CNSA 2.0 signs with ML-DSA-87, which RFC 9980 has only together with
		// Ed448. Nothing is chosen for the caller: the zero Type is Curve25519,
		// so leaving it unset cannot be told from naming it, and the other type
		// makes a version 6 key.
		if o.PrimaryKey == nil && o.Type != MLDSA87Ed448 && edit.Policy.NewSignature == policy.MLDSA87 {
			err = errs.Wrap(errs.ErrPolicy, "openpgp: this policy does not take the key type; set GenerateOptions.Type to MLDSA87Ed448 (RFC 9980)", err)
		}
		return nil, err
	}
	e := &editor{o: edit, key: &signing{key: &Key{Public: public}, signer: primary.signer}}
	if err := e.chooseHash(); err != nil {
		return nil, err
	}
	aead := o.Type != Curve25519Legacy
	list := []*packet.Framed{{Packet: first}}
	add := func(p packet.Packet) { list = append(list, &packet.Framed{Packet: p}) }
	about := describing(usage, lifetime, aead)
	if version == 6 {
		s, err := e.selfSign(packet.SigDirectKey, nil, nil, about...)
		if err != nil {
			return nil, err
		}
		add(s)
	}
	for i, id := range o.UserIDs {
		var extra []packet.Subpacket
		if version != 6 {
			extra = slices.Clone(about)
		}
		if i == 0 && len(o.UserIDs) > 1 {
			extra = append(extra, subpacket(packet.SubPrimaryUserID, false, 1))
		}
		u := &UserID{ID: id}
		s, err := e.selfSign(packet.SigPositiveCertification, nil, u, extra...)
		if err != nil {
			return nil, err
		}
		add(&packet.UserID{ID: []byte(id)})
		add(s)
	}
	if o.PrimaryKey == nil && !o.SigningOnly {
		sub, sig, err := e.newSubkey(o.Type, UsageEncryptCommunications|UsageEncryptStorage, lifetime, o.Passphrase)
		if err != nil {
			return nil, err
		}
		add(sub)
		add(sig)
	}
	return certificateOf(list)
}
