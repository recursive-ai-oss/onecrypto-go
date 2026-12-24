package gnupg_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/gnupg"
	"recursiveai.org/go/onecrypto/policy"
)

const passphrase = "correct horse"

var at = time.Unix(1735689600, 0)

func read(t testing.TB, name string) []byte {
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ring(t testing.TB, name string) openpgp.Keyring {
	r, err := openpgp.ParseCertificates(read(t, name), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func unhex(s string) string {
	b, _ := hex.DecodeString(s)
	return string(b)
}

func TestKeybox(t *testing.T) {
	data := read(t, "pubring.kbx")
	box, err := gnupg.ParseKeybox(data, gnupg.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := box.WriteTo(&out); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("not written back as read: %v", err)
	}
	for _, b := range box.Blobs {
		if !b.ChecksumValid {
			t.Error("checksum")
		}
	}

	made := gnupg.NewKeybox(at)
	certs, err := box.Certificates(gnupg.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if err := made.Add(certs[0]); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	made.WriteTo(&out)
	again, err := gnupg.ParseKeybox(out.Bytes(), gnupg.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	b := again.Blobs[0]
	if !b.ChecksumValid || len(b.Names) != 2 || b.Names[0] != box.Blobs[0].Names[0] || !bytes.Equal(b.Fingerprints[1], box.Blobs[0].Fingerprints[1]) {
		t.Errorf("blob made: %q", b.Names)
	}

	flipped := bytes.Clone(data)
	flipped[len(flipped)-1] ^= 1
	if box, err := gnupg.ParseKeybox(flipped, gnupg.Limits{}); err != nil || box.Blobs[len(box.Blobs)-1].ChecksumValid {
		t.Error("altered checksum not reported")
	}
	for _, n := range []int{0, 4, 31, 40, len(data) - 1} {
		if _, err := gnupg.ParseKeybox(data[:n], gnupg.Limits{}); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("truncated at %d: %v", n, err)
		}
	}
	if _, err := gnupg.ParseKeybox(data, gnupg.Limits{MaxBlobs: 2}); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error(err)
	}
}

func TestKeyring(t *testing.T) {
	data := read(t, "pubring.gpg")
	k, err := gnupg.ParseKeyring(data, gnupg.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := k.WriteTo(&out); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("not written back as read: %v", err)
	}
	if k.RingTrust.KeySources == 0 || k.RingTrust.Signatures == 0 || k.RingTrust.UserIDSources == 0 {
		t.Errorf("%+v", k.RingTrust)
	}
}

// Each key GnuPG protected signs or decrypts, and the public certificate or a
// message GnuPG made judges the result.
func TestHomeKeys(t *testing.T) {
	h, err := gnupg.OpenHome(os.DirFS("testdata"), gnupg.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(h.KeyFiles) != 6 || h.TrustDB == nil || len(h.SecretKeys()) != 6 {
		t.Fatalf("%d key files, %d secret keys", len(h.KeyFiles), len(h.SecretKeys()))
	}
	for _, name := range []string{"rsa", "curve25519", "plain"} {
		cert := ring(t, name+".pub")[0]
		for _, key := range cert.Keys() {
			f := h.KeyFile(key.Public)
			if f == nil {
				t.Fatal(name, "no key file")
			}
			if f.Protection == gnupg.ProtectionOCB {
				if _, err := f.Unlock([]byte("wrong")); !errors.Is(err, onecrypto.ErrPassphrase) {
					t.Error(name, err)
				}
			}
			secret, err := f.Unlock([]byte(passphrase))
			if err != nil {
				t.Fatal(name, err)
			}
			with, err := f.Attach(cert, secret)
			if err != nil {
				t.Fatal(name, err)
			}
			if key.IsPrimary() {
				var sig bytes.Buffer
				if err := openpgp.SignDetached(&sig, bytes.NewReader([]byte("text")), []openpgp.Signer{{Certificate: with}}, nil); err != nil {
					t.Fatal(name, err)
				}
				r, err := openpgp.VerifyDetached(&sig, bytes.NewReader([]byte("text")), &openpgp.VerifyOptions{Signers: openpgp.Keyring{cert}})
				if err != nil || r.Signatures[0].Status != openpgp.StatusValid {
					t.Error(name, err)
				}
			} else if _, _, err := openpgp.DecryptBytes(read(t, name+".msg"), openpgp.Keyring{with}, nil); err != nil {
				t.Error(name, err)
			}
		}
	}
	other := h.KeyFile(ring(t, "plain.pub")[0].Primary.Public)
	secret, _ := other.Unlock(nil)
	if _, err := other.Attach(ring(t, "rsa.pub")[0], secret); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Error(err)
	}
}

func TestKeyFileLimits(t *testing.T) {
	data := read(t, "private-keys-v1.d/055D184F104566E708E2263952CADEE0316CD8AA.key")
	for _, l := range []gnupg.Limits{{MaxKeyFileSize: 32}, {MaxDepth: 1}} {
		if _, err := gnupg.ParseKeyFile(data, l); !errors.Is(err, onecrypto.ErrLimit) {
			t.Error(err)
		}
	}
	f, err := gnupg.ParseKeyFile(data, gnupg.Limits{MaxS2KCount: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Unlock([]byte(passphrase)); !errors.Is(err, onecrypto.ErrLimit) {
		t.Error(err)
	}
	// Altering the public part, which the protection authenticates.
	altered := bytes.Replace(data, []byte("#010001#"), []byte("#010003#"), 1)
	if f, err = gnupg.ParseKeyFile(altered, gnupg.Limits{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Unlock([]byte(passphrase)); !errors.Is(err, onecrypto.ErrPassphrase) {
		t.Error(err)
	}
}

func TestOwnerTrustAndTrustDB(t *testing.T) {
	entries, err := gnupg.ParseOwnerTrust(read(t, "ownertrust.txt"), gnupg.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	db, err := gnupg.ParseTrustDB(read(t, "trustdb.gpg"), gnupg.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gnupg.FormatOwnerTrust(entries), gnupg.FormatOwnerTrust(db.OwnerTrust)) {
		t.Errorf("the export and the database differ:\n%s\n%s", gnupg.FormatOwnerTrust(entries), gnupg.FormatOwnerTrust(db.OwnerTrust))
	}
	for _, bad := range []string{"AB:6:\n", "x\n", string(bytes.Repeat([]byte("A"), 40)) + ":256:\n"} {
		if _, err := gnupg.ParseOwnerTrust([]byte(bad), gnupg.Limits{}); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// shared-edge.pgp: a trusts b at 60 as a meta-introducer; b delegates to c and
// d, which both certify e. Both paths go through the one edge from a to b.
func TestTrust(t *testing.T) {
	n, err := gnupg.NewNetwork(ring(t, "shared-edge.pgp"), &gnupg.NetworkOptions{Time: at})
	if err != nil {
		t.Fatal(err)
	}
	a := unhex("d6c3a8ef0c007752f202f419f815564c6f877ed9")
	e := unhex("2ba0e3947df9d4a190558728e81a3db8fb3290f2")
	if got := len(n.Certifications()); got != 5 {
		t.Fatalf("%d certifications", got)
	}
	r, err := n.Authenticate([][]byte{[]byte(a)}, []byte(e), "e <e@example.org>", 0)
	if err != nil || r.Authenticated || r.Amount != 60 {
		t.Errorf("%+v %v", r, err)
	}
	// The chains add up to the amount, and each ends at the binding.
	total := 0
	for _, p := range r.Paths {
		if p.Certifications[0].Issuer != a || p.Certifications[len(p.Certifications)-1].Target != e {
			t.Errorf("a path from %X: %+v", a, p)
		}
		total += p.Amount
	}
	if total != r.Amount || (r.Reason == "") != r.Authenticated {
		t.Errorf("paths carry %d of %d, reason %q", total, r.Amount, r.Reason)
	}
	valid, err := n.Classic(map[string]gnupg.OwnerTrust{a: gnupg.TrustUltimate}, nil)
	if err != nil || valid[a]["a <a@example.org>"] != gnupg.ValidityUltimate {
		t.Errorf("%v %v", valid, err)
	}
	for _, l := range []gnupg.TrustLimits{{Certificates: 2}, {Certifications: 1}} {
		if _, err := gnupg.NewNetwork(ring(t, "shared-edge.pgp"), &gnupg.NetworkOptions{Time: at, Limits: l}); !errors.Is(err, onecrypto.ErrLimit) {
			t.Error(err)
		}
	}
}

func TestRegexp(t *testing.T) {
	for _, c := range []struct {
		pattern, text string
		want          bool
	}{
		{`<[^>]+[@.]example\.org>$`, "A <a@sub.example.org>", true},
		{`<[^>]+[@.]example\.org>$`, "A <a@badexample.org>", false},
		{`^[]a-]+$`, "]-a", true},
		{`^a\d$`, "a1", false}, // "\" only quotes
		{`^a{2}$`, "aa", false},
		{`^[[:alpha:]]$`, "a", false},
		{`(?i)a`, "", false},
	} {
		re, err := gnupg.CompileRegexp(c.pattern, 0)
		if err != nil {
			if c.want || c.pattern != `(?i)a` {
				t.Errorf("%s: %v", c.pattern, err)
			}
			continue
		}
		if got := re.MatchString(c.text); got != c.want {
			t.Errorf("%s on %q: %v", c.pattern, c.text, got)
		}
	}
	for _, bad := range []string{"(a", "a)", "[a", "*a", "a**", `a\`, "[b-a]"} {
		if _, err := gnupg.CompileRegexp(bad, 0); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestCertDir(t *testing.T) {
	ctx := context.Background()
	d := gnupg.NewCertDir(t.TempDir(), gnupg.Limits{})
	if names, err := d.Names(); err != nil || len(names) != 0 {
		t.Fatal(names, err)
	}
	base := ring(t, "merge-base.pub")[0]
	name, err := d.Insert(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	first, err := d.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, changed, err := d.GetIfChanged(name, first.Tag); changed || err != nil {
		t.Error("unchanged file reported changed", err)
	}
	// A reader that keeps opening the file does not stop it being replaced.
	stop, read := make(chan struct{}), make(chan error, 1)
	go func() {
		for {
			if _, err := d.Get(name); err != nil {
				read <- err
				return
			}
			select {
			case <-stop:
				read <- nil
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	_, err = d.Insert(ctx, ring(t, "merge-uid.pub")[0])
	close(stop)
	if err := errors.Join(err, <-read); err != nil {
		t.Fatal(err)
	}
	if c, changed, err := d.GetIfChanged(name, first.Tag); !changed || err != nil || len(c.Data) <= len(first.Data) {
		t.Error("merge not seen", err)
	}
	for _, bad := range []string{"../x", "ab", "AB" + name[2:], name[:2] + "/" + name[2:]} {
		if _, err := d.Get(bad); !errors.Is(err, onecrypto.ErrFormat) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	if _, err := d.Get(gnupg.TrustRootName); !errors.Is(err, fs.ErrNotExist) {
		t.Error(err)
	}
	if err := d.InsertTrustRoot(ctx, base); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertTrustRoot(ctx, ring(t, "rsa.pub")[0]); !errors.Is(err, onecrypto.ErrWrongKey) {
		t.Error("another trust root accepted", err)
	}
}

func FuzzParseKeybox(f *testing.F) {
	f.Add(read(f, "pubring.kbx"))
	f.Fuzz(func(t *testing.T, data []byte) {
		k, err := gnupg.ParseKeybox(data, gnupg.Limits{MaxBlobs: 64})
		if err != nil {
			return
		}
		var out bytes.Buffer
		k.WriteTo(&out)
		if !bytes.Equal(out.Bytes(), data) {
			t.Fatal("not written back as read")
		}
	})
}

func FuzzParseKeyring(f *testing.F) {
	f.Add(read(f, "pubring.gpg"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if k, err := gnupg.ParseKeyring(data, gnupg.Limits{}); err == nil {
			var out bytes.Buffer
			if _, err := k.WriteTo(&out); err != nil {
				t.Fatal(err)
			}
			if _, err := gnupg.ParseKeyring(out.Bytes(), gnupg.Limits{}); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func FuzzParseKeyFile(f *testing.F) {
	f.Add(read(f, "private-keys-v1.d/592ACA71C841223B9EDB338373F67BFB142351D5.key"))
	f.Add(read(f, "private-keys-v1.d/BD3976BA80D4F38B96114A38BD8026BF5B379CC7.key"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if k, err := gnupg.ParseKeyFile(data, gnupg.Limits{MaxS2KCount: 4096}); err == nil {
			k.Unlock([]byte(passphrase))
		}
	})
}

func FuzzParseTrust(f *testing.F) {
	f.Add(read(f, "trustdb.gpg"))
	f.Add(read(f, "ownertrust.txt"))
	f.Fuzz(func(t *testing.T, data []byte) {
		gnupg.ParseTrustDB(data, gnupg.Limits{})
		if e, err := gnupg.ParseOwnerTrust(data, gnupg.Limits{}); err == nil {
			if _, err := gnupg.ParseOwnerTrust(gnupg.FormatOwnerTrust(e), gnupg.Limits{}); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func FuzzCompileRegexp(f *testing.F) {
	f.Add(`<[^>]+[@.]example\.org>$`, "A <a@example.org>")
	f.Fuzz(func(t *testing.T, pattern, text string) {
		if re, err := gnupg.CompileRegexp(pattern, 256); err == nil {
			re.MatchString(text)
		}
	})
}

func FuzzNewNetwork(f *testing.F) {
	f.Add(read(f, "shared-edge.pgp"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := openpgp.ParseCertificates(data, policy.Limits{})
		if err != nil {
			return
		}
		n, err := gnupg.NewNetwork(r, &gnupg.NetworkOptions{Time: at, Limits: gnupg.TrustLimits{Certifications: 64, Work: 10000}})
		if err != nil {
			return
		}
		trust := map[string]gnupg.OwnerTrust{string(r[0].Fingerprint()): gnupg.TrustUltimate}
		n.Classic(trust, nil)
		n.Authenticate([][]byte{r[0].Fingerprint()}, r[len(r)-1].Fingerprint(), "", 0)
	})
}

func TestKeyFileCBC(t *testing.T) {
	f, err := gnupg.ParseKeyFile(read(t, "cbc.key"), gnupg.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if f.Protection != gnupg.ProtectionCBC {
		t.Fatal(f.Protection)
	}
	if _, err := f.Unlock([]byte("wrong")); !errors.Is(err, onecrypto.ErrPassphrase) {
		t.Error(err)
	}
	secret, err := f.Unlock([]byte(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	with, err := f.Attach(ring(t, "plain.pub")[0], secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := openpgp.SignDetached(io.Discard, bytes.NewReader(nil), []openpgp.Signer{{Certificate: with}}, nil); err != nil {
		t.Error(err)
	}
}

// A secret key of an unknown version is left out of the public form with all
// that follows it up to the next key, so that nothing of it passes to the
// certificate before (RFC 9580 10.1.5).
func TestKeyringLeavesUnknownSecretKeyOutWhole(t *testing.T) {
	pub := read(t, "rsa.pub")
	// New format packets: tag, length, body. Version 99 is not defined.
	primary := []byte{0xc5, 2, 99, 0}
	subkey := []byte{0xc7, 2, 99, 0}
	userID := []byte{0xcd, 1, 'x'}
	data := []byte{0xca, 1, 'x'} // a marker stands for what follows a key
	for _, c := range []struct {
		name string
		tail [][]byte
		want [][]byte
	}{
		{"primary key", [][]byte{primary, userID, data, subkey, userID}, nil},
		{"subkey", [][]byte{subkey, data, userID}, [][]byte{userID}},
		{"next certificate", [][]byte{primary, userID, pub}, [][]byte{pub}},
	} {
		k, err := gnupg.ParseKeyring(bytes.Join(append([][]byte{pub}, c.tail...), nil), gnupg.Limits{})
		if err != nil {
			t.Fatal(c.name, err)
		}
		var out bytes.Buffer
		if _, err := k.WriteTo(&out); err != nil {
			t.Fatal(c.name, err)
		}
		if want := bytes.Join(append([][]byte{pub}, c.want...), nil); !bytes.Equal(out.Bytes(), want) {
			t.Errorf("%s: wrote %d octets, want %d", c.name, out.Len(), len(want))
		}
	}
}
