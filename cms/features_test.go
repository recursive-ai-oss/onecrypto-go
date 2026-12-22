package cms_test

import (
	"bytes"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"testing/iotest"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/cms"
	"recursiveai.org/go/onecrypto/der"
	"recursiveai.org/go/onecrypto/policy"
)

func children(t testing.TB, raw []byte) []der.Element {
	t.Helper()
	e, err := der.Options{}.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	f, err := e.Children()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// wrap puts the content inside an element with the identifier of like.
func wrap(like der.Element, parts ...[]byte) []byte {
	content := bytes.Join(parts, nil)
	return append(der.AppendHeader(nil, like.Class, like.Tag, true, len(content)), content...)
}

func raws(f []der.Element) [][]byte {
	out := make([][]byte, len(f))
	for i, e := range f {
		out[i] = e.Raw
	}
	return out
}

// rewrite rebuilds a DER message after changing the encapsulated content info
// and the fields of its first SignerInfo.
func rewrite(t testing.TB, msg []byte, encap []byte, signer func([][]byte) [][]byte) []byte {
	t.Helper()
	outer := children(t, msg)
	wrapper := outer[1]
	sdElement, err := wrapper.Explicit()
	if err != nil {
		t.Fatal(err)
	}
	sd := children(t, sdElement.Raw)
	fields := raws(sd)
	if encap != nil {
		fields[2] = encap
	}
	infos := sd[len(sd)-1]
	list := children(t, infos.Raw)
	if signer != nil {
		first := raws(list)
		first[0] = wrap(list[0], signer(raws(children(t, list[0].Raw)))...)
		fields[len(fields)-1] = wrap(infos, first...)
	}
	e, err := der.Options{}.Decode(msg)
	if err != nil {
		t.Fatal(err)
	}
	return wrap(e, outer[0].Raw, wrap(wrapper, wrap(sdElement, fields...)))
}

func encapsulated(content []byte, detached bool) []byte {
	return encode(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.OID(cms.OIDData)
			if !detached {
				b.Explicit(0, func(b *der.Builder) { b.OctetString(content) })
			}
		})
	})
}

func rule(err error) string {
	var se *cms.SignerError
	if errors.As(err, &se) {
		return se.Rule
	}
	return ""
}

// The signed attributes of a message, sent as the content of a message without
// any, carry a signature that checks. Every way of verifying refuses that.
func TestStrippedAttributes(t *testing.T) {
	original := read(t, "openssl/p256.der")
	sd, err := cms.ParseSignedData(original, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	content := sd.Signers[0].SignedAttributesDER()
	strip := func(f [][]byte) [][]byte {
		// version, sid, digestAlgorithm, [0], signatureAlgorithm, signature.
		return append(f[:3:3], f[4:]...)
	}
	attached := rewrite(t, original, encapsulated(content, false), strip)
	detached := rewrite(t, original, encapsulated(nil, true), strip)
	check := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, onecrypto.ErrTampered) || rule(err) != "stripped-attributes" {
			t.Errorf("%s: %v", name, err)
		}
	}
	got, _, err := cms.VerifyBytes(attached, sigOnly)
	check("in memory", err)
	if got != nil {
		t.Error("content returned")
	}
	_, err = cms.Verify(nil, iotest.OneByteReader(bytes.NewReader(attached)), sigOnly)
	check("streamed", err)
	_, err = cms.VerifyDetached(bytes.NewReader(detached), iotest.OneByteReader(bytes.NewReader(content)), sigOnly)
	check("detached", err)

	// Ordinary content that only starts like a set is not refused.
	noattr := read(t, "openssl/p256-noattr.der")
	if _, _, err := cms.VerifyBytes(noattr, sigOnly); err != nil {
		t.Error(err)
	}
	cut := rewrite(t, original, encapsulated(content[:len(content)-1], false), strip)
	if _, _, err := cms.VerifyBytes(cut, sigOnly); rule(err) != "signature" {
		t.Error("cut set:", err)
	}
}

// Messages OpenSSL made with SHA-3, RSASSA-PSS keys and the PSS parameter
// forms crypto/rsa cannot express.
func TestOpenSSLAlgorithms(t *testing.T) {
	content := read(t, "openssl/content.txt")
	for _, name := range []string{
		"rsa-sha3-256", "rsa-sha3-384", "rsa-sha3-512", "p256-sha3-256", "p256-sha3-384", "p256-sha3-512",
		"rsa-pss-salt0", "rsa-pss-mgf1-sha1", "rsa-pss-mgf1-sha512-salt0", "rsa-pss-salt-max",
		"pss-key", "pss-key-restricted",
	} {
		t.Run(name, func(t *testing.T) {
			msg := read(t, "algorithms/"+name+".der")
			got, res, err := cms.VerifyBytes(msg, sigOnly)
			if err != nil || !bytes.Equal(got, content) {
				t.Fatal(err)
			}
			s := res.Signers[0]
			// MGF1 over SHA-1 is flagged like any use of SHA-1.
			if (len(s.Warnings) > 0) != (name == "rsa-pss-mgf1-sha1") {
				t.Error("warnings:", s.Warnings)
			}
			if s.RSAPSS != strings.Contains(name, "pss") {
				t.Error("RSAPSS:", s.RSAPSS)
			}
			if _, err := cms.Verify(nil, bytes.NewReader(msg), sigOnly); err != nil {
				t.Error("stream:", err)
			}
			// The signature is the last thing in the message.
			for _, back := range []int{1, 2, 40, 60} {
				bad := bytes.Clone(msg)
				bad[len(bad)-back] ^= 1
				if _, _, err := cms.VerifyBytes(bad, sigOnly); !errors.Is(err, onecrypto.ErrTampered) {
					t.Errorf("byte %d from the end changed: %v", back, err)
				}
			}
		})
	}
}

// An id-RSASSA-PSS key makes no other kind of signature, nor one outside its
// parameters (RFC 4055).
func TestPSSKeyRestrictions(t *testing.T) {
	replace := func(name string, algorithm []byte) error {
		msg := rewrite(t, read(t, "algorithms/"+name+".der"), nil, func(f [][]byte) [][]byte {
			f[len(f)-2] = algorithm
			return f
		})
		sd, err := cms.ParseSignedData(msg, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		// OpenSSL may protect the algorithms, which is another check.
		if _, ok := sd.Signers[0].SignedAttribute(cms.OIDAttributeAlgorithmProtection); ok {
			t.Skip("algorithm protection present")
		}
		_, err = sd.Verify(sigOnly)
		return err
	}
	if err := replace("pss-key", algorithm(oidRSA, []byte{5, 0})); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Error("PKCS #1 v1.5:", err)
	}
	short := algorithm(oidPSS, encode(func(b *der.Builder) {
		b.Sequence(func(b *der.Builder) {
			b.Explicit(0, func(b *der.Builder) { b.Raw(algorithm(oidSHA384)) })
			b.Explicit(1, func(b *der.Builder) { b.Raw(algorithm(oidMGF1, algorithm(oidSHA384))) })
			b.Explicit(2, func(b *der.Builder) { b.Int64(32) })
		})
	}))
	if err := replace("pss-key-restricted", short); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Error("salt below the key's:", err)
	}
}

// RFC 4134 4.4 carries a countersignature.
func TestRFC4134Countersignature(t *testing.T) {
	msg := read(t, "rfc4134/4.4.bin")
	var certs []*x509.Certificate
	for _, name := range []string{"AliceRSASignByCarl", "DianeRSASignByCarl"} {
		c, err := x509.ParseCertificate(read(t, "rfc4134/"+name+".cer"))
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c)
	}
	opts := &cms.VerifyOptions{SignatureOnly: true, Certificates: certs}
	check := func(msg []byte) (*cms.SignerResult, *cms.SignerResult) {
		t.Helper()
		sd, err := cms.ParseSignedData(msg, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		var res *cms.Result
		if sd.Detached {
			res, err = sd.VerifyDetached(bytes.NewReader(read(t, "rfc4134/ExContent.bin")), opts)
		} else {
			res, err = sd.Verify(opts)
		}
		// The signer uses DSA, which is not read.
		if !errors.Is(err, onecrypto.ErrUnsupported) {
			t.Fatal(err)
		}
		s := res.Signers[0]
		if len(s.Countersignatures) != 1 {
			t.Fatal("countersignatures:", len(s.Countersignatures))
		}
		return s, s.Countersignatures[0]
	}
	// The countersignature itself holds, but over a signature that cannot be
	// checked it is not good.
	s, counter := check(msg)
	if s.SignatureValid || counter.SignatureValid || rule(counter.SignatureError) != "countersignatures" ||
		checkStatus(counter, "signature") != cms.CheckPassed || checkStatus(s, "countersignatures") != cms.CheckFailed {
		t.Errorf("signer %v, countersignature %v", s.SignatureError, counter.SignatureError)
	}
	// Changing the countersigned signature value breaks the countersignature.
	sd, _ := cms.ParseSignedData(msg, policy.Limits{})
	bad := bytes.Clone(msg)
	i := bytes.Index(bad, sd.Signers[0].Signature)
	bad[i+len(sd.Signers[0].Signature)-1] ^= 1
	if _, counter = check(bad); counter.SignatureValid || !errors.Is(counter.SignatureError, onecrypto.ErrTampered) {
		t.Error("after a change:", counter.SignatureError)
	}
}
