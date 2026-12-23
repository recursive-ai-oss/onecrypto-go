package pkix_test

import (
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/brainpool"
	"recursiveai.org/go/onecrypto/ed448"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/x448"
)

// spki encodes a SubjectPublicKeyInfo.
func spki(t *testing.T, algorithm asn1.ObjectIdentifier, parameters any, key []byte) pkix.PublicKeyInfo {
	t.Helper()
	var info struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		PublicKey asn1.BitString
	}
	info.Algorithm.Algorithm = algorithm
	if parameters != nil {
		der, err := asn1.Marshal(parameters)
		if err != nil {
			t.Fatal(err)
		}
		info.Algorithm.Parameters.FullBytes = der
	}
	info.PublicKey = asn1.BitString{Bytes: key, BitLength: 8 * len(key)}
	der, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	p, err := pkix.ParsePublicKeyInfo(der)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCurveKeys(t *testing.T) {
	ec := asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	edOID, xOID := asn1.ObjectIdentifier{1, 3, 101, 113}, asn1.ObjectIdentifier{1, 3, 101, 111}
	edKey, _, err := ed448.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	xKey, err := x448.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	check := func(info pkix.PublicKeyInfo, want policy.Algorithm) {
		t.Helper()
		k, err := info.Key()
		if err != nil {
			t.Fatal(want, err)
		}
		if got := policy.KeyAlgorithm(k); got != want {
			t.Fatal("got", got, "want", want)
		}
		for _, p := range []*policy.Policy{policy.Standard(), policy.Strict()} {
			if p.CheckKey(k, policy.UseSign, time.Time{}).Verdict != policy.Accepted {
				t.Fatal(want, "not accepted")
			}
		}
		if policy.CNSA2().CheckKey(k, policy.UseSign, time.Time{}).Verdict != policy.Rejected {
			t.Fatal(want, "accepted by CNSA 2.0")
		}
	}
	check(spki(t, edOID, nil, edKey), policy.Ed448)
	check(spki(t, xOID, nil, xKey.PublicKey().Bytes()), policy.X448)
	for curve, name := range map[*brainpool.Curve]policy.Algorithm{
		brainpool.P256r1(): policy.BrainpoolP256r1,
		brainpool.P384r1(): policy.BrainpoolP384r1,
		brainpool.P512r1(): policy.BrainpoolP512r1,
	} {
		key, err := brainpool.GenerateKey(curve, nil)
		if err != nil {
			t.Fatal(err)
		}
		point := key.PublicKey().Bytes()
		check(spki(t, ec, curve.OID(), point), name)
		bad := append([]byte(nil), point...)
		bad[len(bad)-1] ^= 1
		if _, err := spki(t, ec, curve.OID(), bad).Key(); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error("point off the curve:", err)
		}
	}
	for _, info := range []pkix.PublicKeyInfo{
		spki(t, edOID, asn1.NullRawValue, edKey),
		spki(t, edOID, nil, edKey[:56]),
		spki(t, xOID, asn1.NullRawValue, xKey.PublicKey().Bytes()),
		spki(t, xOID, nil, edKey),
	} {
		if _, err := info.Key(); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error("malformed key:", err)
		}
	}
}

// Keys with explicit, altered or foreign domain parameters must not be read as
// points of a named curve.
func TestWycheproofBrainpoolKeys(t *testing.T) {
	for _, bits := range []string{"256", "384", "512"} {
		data, err := os.ReadFile("../brainpool/testdata/ecdh_brainpoolP" + bits + "r1.json")
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			TestGroups []struct {
				Tests []struct {
					TcID                    int
					Public, Private, Result string
				}
			}
		}
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
		for _, g := range v.TestGroups {
			for _, x := range g.Tests {
				der, err := hex.DecodeString(x.Public)
				if err != nil {
					t.Fatal(err)
				}
				info, err := pkix.ParsePublicKeyInfo(der)
				var key any
				if err == nil {
					key, err = info.Key()
				}
				k, ours := key.(*brainpool.PublicKey)
				ours = ours && err == nil && k.Curve().Name() == "brainpoolP"+bits+"r1"
				switch {
				case x.Result == "valid" && !ours:
					t.Errorf("P%s tcId %d refused: %v", bits, x.TcID, err)
				case x.Result == "invalid" && ours:
					// The vector may be invalid for its private key only.
					t.Errorf("P%s tcId %d accepted", bits, x.TcID)
				}
			}
		}
	}
}
