package ades_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pkix"
	"recursiveai.org/go/onecrypto/xmldsig"
)

var twoFiles = []ades.ASiCFile{{Name: "a.txt", Data: []byte("first")}, {Name: "docs/b.txt", Data: []byte("second")}}

func newContainer(t testing.TB, files []ades.ASiCFile) *ades.ASiC {
	a, err := ades.NewASiC(0, files)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func verifyContainer(t testing.TB, a *ades.ASiC, o *ades.VerifyOptions) (*ades.ASiCResult, error) {
	data, err := a.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	res, err := ades.VerifyASiC(data, o)
	if res == nil {
		t.Fatal(err)
	}
	return res, err
}

func setFile(a *ades.ASiC, name string, data []byte) {
	i := slices.IndexFunc(a.Files, func(f ades.ASiCFile) bool { return f.Name == name })
	if i < 0 {
		a.Files = append(a.Files, ades.ASiCFile{Name: name, Data: data})
		return
	}
	a.Files[i].Data = data
}

func TestASiCSignatures(t *testing.T) {
	p := newPKI(t)
	ctx := context.Background()
	for kind, sign := range map[string]func(*ades.ASiC) error{
		"CAdES":      func(a *ades.ASiC) error { return a.SignCAdES(ctx, nil, p.cms(), p.cadesOptions(ades.LevelLT)) },
		"XAdES":      func(a *ades.ASiC) error { return a.SignXAdES(ctx, nil, p.signer, p.options(ades.LevelLT)) },
		"time-stamp": func(a *ades.ASiC) error { return a.Timestamp(ctx, nil, &ades.AugmentOptions{Timestamper: p.tsa}) },
	} {
		for _, files := range [][]ades.ASiCFile{twoFiles[:1], twoFiles} {
			a := newContainer(t, files)
			if err := sign(a); err != nil {
				t.Fatal(kind, err)
			}
			// Nobody signs a container of time-stamps, which has to be accepted
			// on purpose.
			trust := func() *ades.VerifyOptions {
				o := p.trust()
				o.AllowTimestampOnlyFiles = kind == "time-stamp"
				return o
			}
			res, err := verifyContainer(t, a, trust())
			if err != nil || len(res.Uncovered) != 0 || len(res.Signatures) != 1 || len(res.Signatures[0].Covered) != len(files) {
				t.Fatal(kind, len(files), err, res.Uncovered)
			}

			setFile(a, "added.txt", []byte("added"))
			res, err = verifyContainer(t, a, trust())
			want := []string{"added.txt"}
			if len(files) == 1 && kind != "XAdES" {
				// Two files in ASiC-S: nothing says which is signed.
				want = []string{"a.txt", "added.txt"}
			}
			if err == nil || !slices.Equal(res.Uncovered, want) {
				t.Error(kind, len(files), "added file:", err, res.Uncovered)
			}
			o := trust()
			o.AllowUncoveredFiles = true
			res, err = verifyContainer(t, a, o)
			// An ASiC-S container holds one file, whatever is allowed.
			if (err == nil) != (len(files) > 1) || !slices.Equal(res.Uncovered, want) {
				t.Error(kind, len(files), "added file allowed:", err)
			}

			a.Files = slices.DeleteFunc(a.Files, func(f ades.ASiCFile) bool { return f.Name == "added.txt" })
			setFile(a, "a.txt", []byte("changed"))
			res, err = verifyContainer(t, a, trust())
			if !errors.Is(err, onecrypto.ErrTampered) || res.Indication != ades.TotalFailed || slices.Contains(res.Signatures[0].Covered, "a.txt") {
				t.Error(kind, len(files), "changed file:", err, res.Signatures[0].Covered)
			}
		}
	}
}

// A time-stamp whose signature could not be checked vouches for nothing.
func TestASiCUncheckedTokenCoversNothing(t *testing.T) {
	p := newPKI(t)
	a := newContainer(t, twoFiles[:1])
	if err := a.Timestamp(context.Background(), nil, &ades.AugmentOptions{Timestamper: p.tsa}); err != nil {
		t.Fatal(err)
	}
	token, _ := a.File("META-INF/timestamp.tst")
	// ecdsa-with-SHA256, the last time in the SignerInfo, becomes an
	// identifier that names nothing.
	ecdsaSHA256 := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02}
	i := bytes.LastIndex(token, ecdsaSHA256)
	if i < 0 {
		t.Fatal("no algorithm identifier")
	}
	token = bytes.Clone(token)
	token[i+len(ecdsaSHA256)-1] = 0x09
	setFile(a, "META-INF/timestamp.tst", token)
	res, err := verifyContainer(t, a, p.trust())
	if err == nil || len(res.Signatures[0].Covered) != 0 || len(res.Uncovered) != 1 {
		t.Error(err, res.Signatures[0].Covered)
	}
}

func TestASiCWithoutDataFiles(t *testing.T) {
	p := newPKI(t)
	listed := ades.ASiCFile{Name: "META-INF/note", Data: []byte("note")}
	manifest, err := ades.NewASiCManifest("META-INF/signature001.p7s", "application/pkcs7-signature", []ades.ASiCFile{listed}, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	a := &ades.ASiC{Type: ades.ASiCExtended, Files: []ades.ASiCFile{
		listed, {Name: "META-INF/ASiCManifest001.xml", Data: manifest},
		{Name: "META-INF/signature001.p7s", Data: p.cadesSign(t, string(manifest), &ades.CAdESOptions{Detached: true})},
	}}
	res, err := verifyContainer(t, a, p.trust())
	if err == nil || !slices.Contains(res.Findings, ades.FindingStructure) || res.Signatures[0].Indication != ades.TotalPassed {
		t.Error(err, res.Findings)
	}
}

// An archive manifest cannot take a signature file out of verification by
// naming it as its time-stamp.
func TestASiCArchiveManifestNamingASignature(t *testing.T) {
	p := newPKI(t)
	a := newContainer(t, twoFiles)
	if err := a.SignCAdES(context.Background(), nil, p.cms(), nil); err != nil {
		t.Fatal(err)
	}
	setFile(a, "META-INF/signature002.p7s", []byte("not a signature"))
	if _, err := verifyContainer(t, a, p.trust()); err == nil {
		t.Fatal("a junk signature file passed")
	}
	manifest, err := ades.NewASiCManifest("META-INF/signature002.p7s", "application/vnd.etsi.timestamp-token", twoFiles, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	setFile(a, "META-INF/ASiCArchiveManifest.xml", manifest)
	res, err := verifyContainer(t, a, p.trust())
	if err == nil || len(res.Signatures) != 2 {
		t.Error(err, len(res.Signatures))
	}
}

func TestASiCSignatureLimit(t *testing.T) {
	p := newPKI(t)
	a := newContainer(t, twoFiles)
	for range 2 {
		if err := a.SignCAdES(context.Background(), nil, p.cms(), nil); err != nil {
			t.Fatal(err)
		}
	}
	data, err := a.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	o := p.trust()
	o.Limits.MaxSignatures = 1
	if _, err := ades.VerifyASiC(data, o); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error(err)
	}
}

func TestASiCArchive(t *testing.T) {
	p := newPKI(t)
	ctx := context.Background()
	a := newContainer(t, twoFiles)
	if err := a.SignCAdES(ctx, nil, p.cms(), p.cadesOptions(ades.LevelLT)); err != nil {
		t.Fatal(err)
	}
	o := &ades.AugmentOptions{Timestamper: p.tsa, Validation: *p.trust()}
	for i := range 2 {
		if err := a.Archive(ctx, o); err != nil {
			t.Fatal(err)
		}
		res, err := verifyContainer(t, a, p.trust())
		if err != nil || len(res.ArchiveTimestamps) != i+1 || res.Signatures[0].Level != ades.LevelLTA {
			t.Fatal(i, err, len(res.ArchiveTimestamps), res.Signatures[0].Level)
		}
	}
	if err := a.Augment(ctx, ades.LevelLT, o); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Error("augmenting an archived container:", err)
	}
}

// A later archive time-stamp dates the token of an earlier one only when its
// manifest lists that token: otherwise the token may have been made since.
func TestASiCArchiveTokenNotListed(t *testing.T) {
	p := newPKI(t)
	other, err := p.ca.IssueTimeStamping("Other TSA")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	first, second, revoked, verification := now.Add(time.Hour), now.Add(2*time.Hour), now.Add(3*time.Hour), now.Add(4*time.Hour)
	stamp := func(id *pkix.Identity, at time.Time, data []byte) []byte {
		digest := crypto.SHA256.New()
		digest.Write(data)
		token, err := timestamperAt(t, id, &at).Timestamp(context.Background(), crypto.SHA256, digest.Sum(nil))
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	authority, err := pkix.NewAuthority(p.ca.Certificate, p.ca.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := authority.CreateCRL(&pkix.CRLTemplate{
		ThisUpdate: revoked.Add(time.Minute), NextUpdate: now.Add(72 * time.Hour), Number: big.NewInt(now.Unix() + 100),
		Entries: []pkix.RevocationEntry{{SerialNumber: p.tsaID.Certificate.SerialNumber, RevocationDate: revoked, Reason: 1, HasReason: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, listed := range []bool{true, false} {
		files := slices.Clone(twoFiles)
		manifest := func(token string, list []ades.ASiCFile, previous string) []byte {
			m, err := ades.NewASiCManifest(token, "application/vnd.etsi.timestamp-token", list, 0, previous)
			if err != nil {
				t.Fatal(err)
			}
			return m
		}
		earlier := manifest("META-INF/timestamp001.tst", files, "")
		token := stamp(p.tsaID, first, earlier)
		previous := ades.ASiCFile{Name: "META-INF/ASiCArchiveManifest001.xml", Data: earlier}
		list := append(slices.Clone(files), previous)
		tokenFile := ades.ASiCFile{Name: "META-INF/timestamp001.tst", Data: token}
		if listed {
			list = append(list, tokenFile)
		}
		latest := manifest("META-INF/timestamp002.tst", list, previous.Name)
		a := newContainer(t, files)
		a.Files = append(a.Files, previous, tokenFile,
			ades.ASiCFile{Name: "META-INF/ASiCArchiveManifest.xml", Data: latest},
			ades.ASiCFile{Name: "META-INF/timestamp002.tst", Data: stamp(other, second, latest)})
		res, _ := verifyContainer(t, a, &ades.VerifyOptions{Roots: []*x509.Certificate{p.root}, CRLs: [][]byte{crl.Raw}, Time: verification})
		if len(res.ArchiveTimestamps) != 2 || res.ArchiveTimestamps[0].Status != ades.Passed {
			t.Fatal(listed, res.ArchiveTimestamps)
		}
		if got := res.ArchiveTimestamps[1].Status == ades.Passed; got != listed {
			t.Error("token listed:", listed, "passed:", got, res.ArchiveTimestamps[1].Err)
		}
	}
}

func TestASiCManifestRefusals(t *testing.T) {
	if _, err := ades.NewASiCManifest("META-INF/s.p7s", "", twoFiles, crypto.SHA1, ""); !errors.Is(err, onecrypto.ErrUnsupported) {
		t.Error("SHA-1:", err)
	}
	good, err := ades.NewASiCManifest("META-INF/s.p7s", "", twoFiles, 0, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	m, err := ades.ParseASiCManifest(good, xmldsig.Limits{})
	if err != nil || len(m.Objects) != 2 || !m.Objects[0].Rootfile {
		t.Fatal(err)
	}
	for name, c := range map[string][2]string{
		"URL":       {`URI="a.txt"`, `URI="http://example.org/a"`},
		"parent":    {`URI="a.txt"`, `URI="%2e%2e/a"`},
		"twice":     {`URI="docs/b.txt"`, `URI="a.txt"`},
		"truncated": {"</asic:ASiCManifest>", ""},
	} {
		bad := bytes.Replace(good, []byte(c[0]), []byte(c[1]), 1)
		if _, err := ades.ParseASiCManifest(bad, xmldsig.Limits{}); !errors.Is(err, onecrypto.ErrFormat) {
			t.Error(name, err)
		}
	}
}

func TestASiCSimpleXAdESAugment(t *testing.T) {
	p := newPKI(t)
	a := newContainer(t, twoFiles[:1])
	if err := a.SignXAdES(context.Background(), nil, p.signer, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.Augment(context.Background(), ades.LevelLTA, &ades.AugmentOptions{Timestamper: p.tsa, Validation: *p.trust()}); err != nil {
		t.Fatal(err)
	}
	res, err := verifyContainer(t, a, p.trust())
	if err != nil || res.Type != ades.ASiCSimple || res.Signatures[0].Level != ades.LevelLTA {
		t.Error(err, res.Type, res.Signatures[0].Level)
	}
}
