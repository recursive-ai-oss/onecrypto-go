package sigstore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/policy"
)

var beacon = Identity{
	Subject: "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/" +
		"extremely-dangerous-oidc-beacon.yml@refs/heads/main",
	Issuer: "https://token.actions.githubusercontent.com",
}

func read(t testing.TB, parts ...string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{"testdata"}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fixture is a conformance case parsed afresh, so that a test may alter it.
type fixture struct {
	bundle   *Bundle
	artifact []byte
	options  VerifyOptions
}

func load(t testing.TB, name string) *fixture {
	t.Helper()
	optional := func(file, fallback string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", name, file))
		if errors.Is(err, os.ErrNotExist) {
			return read(t, fallback)
		}
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b, err := ParseBundle(read(t, name, "bundle.sigstore.json"), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	root, err := ParseTrustedRoot(optional("trusted_root.json", "public-good.json"), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{bundle: b, artifact: optional("artifact", "a.txt"), options: VerifyOptions{Root: root}}
	if strings.HasPrefix(name, "managed-key") {
		block, _ := pem.Decode(read(t, name, "key.pub"))
		if f.options.PublicKey, err = x509.ParsePKIXPublicKey(block.Bytes); err != nil {
			t.Fatal(err)
		}
	} else {
		id := beacon
		if s, err := os.ReadFile(filepath.Join("testdata", name, "identity")); err == nil {
			id.Subject = strings.TrimSpace(string(s))
		}
		f.options.Identity = &id
	}
	return f
}

func (f *fixture) verify() (*Report, error) {
	return f.bundle.Verify(ArtifactBytes(f.artifact), &f.options)
}

var fixtures = []string{
	"happy-path-v0.1", "happy-path-v0.3", "happy-path-intoto-in-dsse-v3", "rekor2-happy-path",
	"rekor2-dsse-happy-path", "intoto-with-custom-trust-root", "managed-key-happy-path",
	"rekor2-checkpoint-two-sigs-from-origin", "bundle-with-sct-with-extensions",
	"trust-root-tlog-validity-end-inclusive",
}

func TestVectors(t *testing.T) {
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			f := load(t, name)
			r, err := f.verify()
			if err != nil {
				t.Fatal(err)
			}
			if !r.IdentityChecked || r.Time.IsZero() {
				t.Errorf("identity checked %v, time %v", r.IdentityChecked, r.Time)
			}
			for _, x := range r.Results {
				if x.Status == Failed {
					t.Errorf("%s: %s", x.Check, x.Reason)
				}
			}
		})
	}
}

// The entry type intoto 0.0.2.
func TestIntotoEntry(t *testing.T) {
	f := load(t, "intoto-with-custom-trust-root")
	r, _ := f.verify()
	for _, c := range []Check{CheckSignature, CheckArtifact, CheckCertificate, CheckCertificateTimestamp,
		CheckIdentity, CheckLog, CheckLogEntry} {
		if x := r.Result(c); x.Status != Passed {
			t.Errorf("%s is %s: %s", c, x.Status, x.Reason)
		}
	}
	f.bundle.Envelope.Signature = flip(f.bundle.Envelope.Signature)
	r, err := f.verify()
	if err == nil || r.Result(CheckLogEntry).Status != Failed || r.Result(CheckSignature).Status != Failed {
		t.Errorf("altered signature: %v", err)
	}
}

func flip(b []byte) []byte {
	out := bytes.Clone(b)
	out[len(out)-5] ^= 1
	return out
}

// Each alteration must fail the named checks, whatever else it also fails.
func TestRefusals(t *testing.T) {
	const v1, v2, dsse = "happy-path-v0.3", "rekor2-happy-path", "happy-path-intoto-in-dsse-v3"
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entry := func(f *fixture) *LogEntry { return &f.bundle.LogEntries[0] }
	root := func(f *fixture) *TrustedRoot { return f.options.Root }
	past := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	expire := func(list []LogKey) {
		for i := range list {
			list[i].ValidUntil = past
		}
	}
	cases := []struct {
		name, fixture string
		alter         func(*fixture)
		category      error
		failed        []Check
	}{
		{"subject", v1, func(f *fixture) { f.options.Identity.Subject += "x" }, errs.ErrPolicy, []Check{CheckIdentity}},
		{"issuer", v1, func(f *fixture) { f.options.Identity.Issuer = "https://accounts.google.com" }, errs.ErrPolicy, []Check{CheckIdentity}},
		{"artifact", v1, func(f *fixture) { f.artifact = append(f.artifact, 'x') }, errs.ErrTampered, []Check{CheckSignature, CheckArtifact, CheckLogEntry}},
		{"signature", v1, func(f *fixture) { f.bundle.Message.Signature = flip(f.bundle.Message.Signature) }, errs.ErrTampered, []Check{CheckSignature, CheckLogEntry}},
		{"digest", v1, func(f *fixture) { f.bundle.Message.Digest = flip(f.bundle.Message.Digest) }, errs.ErrTampered, []Check{CheckArtifact}},
		{"no authority", v1, func(f *fixture) { root(f).CertificateAuthorities = nil }, errs.ErrPolicy, []Check{CheckCertificate}},
		{"authority expired", v1, func(f *fixture) {
			for i := range root(f).CertificateAuthorities {
				root(f).CertificateAuthorities[i].ValidUntil = past
			}
		}, errs.ErrPolicy, []Check{CheckCertificate}},
		{"no CT log", v1, func(f *fixture) { root(f).CTLogs = nil }, errs.ErrPolicy, []Check{CheckCertificateTimestamp}},
		{"CT key of an unknown algorithm", v1, func(f *fixture) {
			for i := range root(f).CTLogs {
				root(f).CTLogs[i].KeyDetails = ""
			}
		}, errs.ErrUnsupported, []Check{CheckCertificateTimestamp}},
		{"CT key expired", v1, func(f *fixture) { expire(root(f).CTLogs) }, errs.ErrPolicy, []Check{CheckCertificateTimestamp}},
		{"CT key swapped", v1, func(f *fixture) {
			spki, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
			for i := range root(f).CTLogs {
				root(f).CTLogs[i].Key, root(f).CTLogs[i].KeyDetails = spki, "PKIX_ECDSA_P256_SHA_256"
			}
		}, errs.ErrTampered, []Check{CheckCertificateTimestamp}},
		{"no log key", v1, func(f *fixture) { root(f).TransparencyLogs = nil }, errs.ErrPolicy, []Check{CheckLog, CheckSigningTime}},
		{"log key expired", v1, func(f *fixture) { expire(root(f).TransparencyLogs) }, errs.ErrPolicy, []Check{CheckLog, CheckSigningTime}},
		{"log key without a start", v1, func(f *fixture) {
			for i := range root(f).TransparencyLogs {
				root(f).TransparencyLogs[i].ValidFrom = time.Time{}
			}
		}, errs.ErrPolicy, []Check{CheckLog, CheckSigningTime}},
		{"entry timestamp", v1, func(f *fixture) { entry(f).SignedEntryTimestamp = flip(entry(f).SignedEntryTimestamp) }, errs.ErrTampered, []Check{CheckLog, CheckSigningTime}},
		{"integrated time", v1, func(f *fixture) { entry(f).IntegratedTime++ }, errs.ErrTampered, []Check{CheckLog, CheckSigningTime}},
		{"log index", v1, func(f *fixture) { entry(f).LogIndex++ }, errs.ErrTampered, []Check{CheckLog, CheckSigningTime}},
		{"proof hash", v1, func(f *fixture) { entry(f).Proof.Hashes[0] = flip(entry(f).Proof.Hashes[0]) }, errs.ErrTampered, []Check{CheckLog}},
		{"proof index", v1, func(f *fixture) { entry(f).Proof.LogIndex-- }, errs.ErrTampered, []Check{CheckLog}},
		{"tree size", v1, func(f *fixture) { entry(f).Proof.TreeSize++ }, errs.ErrTampered, []Check{CheckLog}},
		{"root hash", v1, func(f *fixture) { entry(f).Proof.RootHash = flip(entry(f).Proof.RootHash) }, errs.ErrTampered, []Check{CheckLog}},
		{"checkpoint text", v1, func(f *fixture) {
			entry(f).Proof.Checkpoint = strings.Replace(entry(f).Proof.Checkpoint, "\n", "0\n", 1)
		}, errs.ErrTampered, []Check{CheckLog}},
		{"no proof", v1, func(f *fixture) { entry(f).Proof = nil }, errs.ErrPolicy, []Check{CheckLog}},
		{"0.1 without a promise", "happy-path-v0.1", func(f *fixture) { entry(f).SignedEntryTimestamp = nil }, errs.ErrPolicy, []Check{CheckLog, CheckSigningTime}},
		{"body", v1, func(f *fixture) { entry(f).Body = load(t, "happy-path-v0.1").bundle.LogEntries[0].Body }, errs.ErrTampered, []Check{CheckLog, CheckLogEntry}},
		{"entry type", v1, func(f *fixture) { entry(f).Kind = "dsse" }, errs.ErrTampered, []Check{CheckLogEntry}},
		{"no entry", v1, func(f *fixture) { f.bundle.LogEntries = nil }, errs.ErrPolicy, []Check{CheckLog, CheckSigningTime}},
		{"no time-stamp", v2, func(f *fixture) { f.bundle.Timestamps = nil }, errs.ErrPolicy, []Check{CheckSigningTime, CheckLog}},
		{"no time-stamp authority", v2, func(f *fixture) { root(f).TimestampAuthorities = nil }, errs.ErrPolicy, []Check{CheckTimestamps, CheckSigningTime}},
		{"time-stamp authority expired", v2, func(f *fixture) { root(f).TimestampAuthorities[0].ValidUntil = past }, errs.ErrPolicy, []Check{CheckTimestamps, CheckSigningTime}},
		{"time-stamp altered", v2, func(f *fixture) { f.bundle.Timestamps[0] = flip(f.bundle.Timestamps[0]) }, nil, []Check{CheckTimestamps, CheckSigningTime, CheckLog}},
		{"time-stamp of another signature", v2, func(f *fixture) {
			f.bundle.Timestamps = load(t, "rekor2-dsse-happy-path").bundle.Timestamps
		}, errs.ErrTampered, []Check{CheckTimestamps, CheckSigningTime, CheckLog}},
		{"one bad time-stamp of two", v2, func(f *fixture) {
			f.bundle.Timestamps = append(f.bundle.Timestamps, load(t, "rekor2-dsse-happy-path").bundle.Timestamps[0])
		}, errs.ErrTampered, []Check{CheckTimestamps}},
		{"envelope payload", dsse, func(f *fixture) { f.bundle.Envelope.Payload = append(f.bundle.Envelope.Payload, ' ') }, errs.ErrTampered, []Check{CheckSignature, CheckLogEntry}},
		{"envelope type", dsse, func(f *fixture) { f.bundle.Envelope.PayloadType += "x" }, errs.ErrTampered, []Check{CheckSignature, CheckArtifact}},
		{"attestation about another artifact", dsse, func(f *fixture) { f.artifact = []byte("other") }, errs.ErrTampered, []Check{CheckArtifact}},
		{"wrong key", "managed-key-happy-path", func(f *fixture) { f.options.PublicKey = &other.PublicKey }, errs.ErrTampered, []Check{CheckSignature, CheckLogEntry}},
		{"identity for a bare key", "managed-key-happy-path", func(f *fixture) {
			f.options.PublicKey, f.options.Identity = nil, &beacon
		}, errs.ErrWrongKey, []Check{CheckIdentity}},
		{"key for a certificate", v1, func(f *fixture) {
			f.options.PublicKey, f.options.Identity = &other.PublicKey, nil
		}, errs.ErrWrongKey, []Check{CheckIdentity}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := load(t, c.fixture)
			c.alter(f)
			r, err := f.verify()
			if err == nil {
				t.Fatal("verified")
			}
			if c.category != nil && !errors.Is(err, c.category) {
				t.Errorf("category of %v", err)
			}
			for _, check := range c.failed {
				if got := r.Result(check); got.Status != Failed {
					t.Errorf("%s is %s; %v", check, got.Status, err)
				}
			}
			// A single named check is the only one the alteration touches.
			if len(c.failed) == 1 {
				for _, x := range r.Results {
					if x.Status == Failed && x.Check != c.failed[0] {
						t.Errorf("also failed: %s: %s", x.Check, x.Reason)
					}
				}
			}
		})
	}
}

func TestOptionalLogAndAnyIdentity(t *testing.T) {
	f := load(t, "rekor2-happy-path")
	f.bundle.LogEntries = nil
	f.options.AllowMissingLogEntry = true
	r, err := f.verify()
	if err != nil {
		t.Fatal(err)
	}
	if r.Result(CheckLog).Status != NotChecked || r.Result(CheckLogEntry).Status != NotChecked {
		t.Error("a missing entry is reported as checked")
	}
	f.bundle.Timestamps = nil
	r, err = f.verify()
	if err == nil || r.Result(CheckSigningTime).Status != Failed || r.Result(CheckCertificate).Status != NotChecked {
		t.Errorf("no time at all: %v", err)
	}

	f = load(t, "happy-path-v0.3")
	f.options.Identity, f.options.AllowAnyIdentity = nil, true
	r, err = f.verify()
	if err != nil {
		t.Fatal(err)
	}
	if r.IdentityChecked || r.Result(CheckIdentity).Status != NotChecked || r.Subject != beacon.Subject || r.Issuer != beacon.Issuer {
		t.Errorf("any identity: %+v", r)
	}
}

func TestOptions(t *testing.T) {
	f := load(t, "happy-path-v0.3")
	root := f.options.Root
	for name, o := range map[string]*VerifyOptions{
		"nil":        nil,
		"no root":    {Identity: &beacon},
		"no one":     {Root: root},
		"two":        {Root: root, Identity: &beacon, AllowAnyIdentity: true},
		"no issuer":  {Root: root, Identity: &Identity{Subject: beacon.Subject}},
		"no subject": {Root: root, Identity: &Identity{Issuer: beacon.Issuer}},
	} {
		r, err := f.bundle.Verify(ArtifactBytes(f.artifact), o)
		if r != nil || !errors.Is(err, errs.ErrPolicy) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if (*Report)(nil).Err() == nil || new(Report).Err() == nil || newReport().Err() == nil {
		t.Error("an empty report has no error")
	}
}

func TestArtifactForms(t *testing.T) {
	f := load(t, "happy-path-v0.3")
	sum := sha256.Sum256(f.artifact)
	for name, a := range map[string]Artifact{
		"reader": ArtifactReader(iotest.OneByteReader(bytes.NewReader(f.artifact))),
		"digest": ArtifactDigest(crypto.SHA256, sum[:]),
	} {
		if _, err := f.bundle.Verify(a, &f.options); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, a := range map[string]Artifact{
		"zero":           {},
		"short digest":   ArtifactDigest(crypto.SHA256, sum[:31]),
		"SHA-1 digest":   ArtifactDigest(crypto.SHA1, sum[:20]),
		"nil reader":     ArtifactReader(nil),
		"failing reader": ArtifactReader(iotest.ErrReader(io.ErrClosedPipe)),
	} {
		if r, err := f.bundle.Verify(a, &f.options); r != nil || err == nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPolicyRefusesKey(t *testing.T) {
	f := load(t, "happy-path-v0.3")
	f.options.Policy = new(policy.Policy)
	if _, err := f.verify(); !errors.Is(err, errs.ErrPolicy) {
		t.Errorf("an empty policy accepted: %v", err)
	}
}

func TestBundleRefused(t *testing.T) {
	good := string(read(t, "happy-path-v0.3", "bundle.sigstore.json"))
	change := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("no %q in the fixture", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	open := strings.Index(good, "{") + 1
	insert := func(member string) string { return good[:open] + member + "," + good[open:] }
	for name, c := range map[string]struct {
		doc      string
		category error
	}{
		"repeated member":  {insert(`"mediaType":"application/vnd.dev.sigstore.bundle+json;version=0.3"`), errs.ErrFormat},
		"unknown member":   {insert(`"critical":true`), errs.ErrFormat},
		"other case":       {change(`"mediaType"`, `"mediatype"`), errs.ErrFormat},
		"snake case":       {change(`"tlogEntries"`, `"tlog_entries"`), errs.ErrFormat},
		"version":          {change("version=0.3", "version=9.9"), errs.ErrUnsupported},
		"negative index":   {change(`"logIndex":`, `"logIndex": "-1", "x":`), errs.ErrFormat},
		"both contents":    {insert(`"dsseEnvelope":{"payloadType":"a","signatures":[{"sig":"AA=="}]}`), errs.ErrFormat},
		"two materials":    {change(`"certificate"`, `"publicKey":{},"certificate"`), errs.ErrFormat},
		"two values":       {good + "{}", errs.ErrFormat},
		"not an object":    {"[]", errs.ErrFormat},
		"invalid UTF-8":    {"{\"mediaType\":\"\xff\"}", errs.ErrFormat},
		"deep":             {strings.Repeat("[", 1000) + strings.Repeat("]", 1000), errs.ErrLimit},
		"line break in it": {change(`"rawBytes": "MI`, `"rawBytes": "\nMI`), errs.ErrFormat},
	} {
		if name == "line break in it" && !strings.Contains(good, `"rawBytes": "MI`) {
			continue
		}
		if _, err := ParseBundle([]byte(c.doc), policy.Limits{}); !errors.Is(err, c.category) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for n := 0; n < len(strings.TrimSpace(good)); n += 97 {
		if _, err := ParseBundle([]byte(good[:n]), policy.Limits{}); err == nil {
			t.Fatalf("accepted %d octets", n)
		}
	}
	for name, l := range map[string]policy.Limits{
		"size": {MaxContentSize: 100}, "values": {MaxElements: 5}, "depth": {MaxDepth: 2},
	} {
		if _, err := ParseBundle([]byte(good), l); !errors.Is(err, errs.ErrLimit) {
			t.Errorf("%s limit: %v", name, err)
		}
	}
}

func TestTrustedRootRefused(t *testing.T) {
	good := string(read(t, "public-good.json"))
	for name, doc := range map[string]string{
		"no start":    strings.Replace(good, `"start"`, `"end"`, 1),
		"bad time":    strings.Replace(good, "2021-01-12T11:53:27Z", "yesterday", 1),
		"bad base64":  strings.Replace(good, `"rawBytes": "M`, `"rawBytes": "!`, 1),
		"unknown":     strings.Replace(good, `"tlogs"`, `"extra": 1, "tlogs"`, 1),
		"media type":  strings.Replace(good, "trustedroot+json;version=0.1", "trustedroot+json;version=7", 1),
		"truncated":   good[:len(good)/2],
		"certificate": strings.Replace(good, `"rawBytes": "MIIB+D`, `"rawBytes": "AAAA+D`, 1),
	} {
		if doc == good {
			t.Fatalf("%s changes nothing", name)
		}
		if _, err := ParseTrustedRoot([]byte(doc), policy.Limits{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The tree hash and audit paths here follow the definitions of RFC 6962 2.1,
// not the verification algorithm under test.
func TestMerkleRoot(t *testing.T) {
	hash := func(prefix byte, parts ...[]byte) []byte {
		s := sha256.Sum256(slices.Concat(append([][]byte{{prefix}}, parts...)...))
		return s[:]
	}
	split := func(n int) int {
		k := 1
		for k*2 < n {
			k *= 2
		}
		return k
	}
	var tree func([][]byte) []byte
	tree = func(d [][]byte) []byte {
		if len(d) == 1 {
			return hash(0, d[0])
		}
		k := split(len(d))
		return hash(1, tree(d[:k]), tree(d[k:]))
	}
	var path func(int, [][]byte) [][]byte
	path = func(m int, d [][]byte) [][]byte {
		if len(d) == 1 {
			return nil
		}
		k := split(len(d))
		if m < k {
			return append(path(m, d[:k]), tree(d[k:]))
		}
		return append(path(m-k, d[k:]), tree(d[:k]))
	}
	var leaves [][]byte
	for n := 1; n <= 33; n++ {
		leaves = append(leaves, fmt.Appendf(nil, "leaf %d", n))
		for m := range n {
			p := path(m, leaves)
			root, err := merkleRoot(leaves[m], int64(m), int64(n), p)
			if err != nil || !bytes.Equal(root, tree(leaves)) {
				t.Fatalf("leaf %d of %d: %v", m, n, err)
			}
			if _, err := merkleRoot(leaves[m], int64(m), int64(n), append(p, root)); err == nil {
				t.Fatalf("leaf %d of %d: a longer path", m, n)
			}
			if len(p) > 0 {
				if _, err := merkleRoot(leaves[m], int64(m), int64(n), p[:len(p)-1]); err == nil {
					t.Fatalf("leaf %d of %d: a shorter path", m, n)
				}
			}
		}
		if _, err := merkleRoot(leaves[0], int64(n), int64(n), nil); err == nil {
			t.Fatal("index beyond the tree")
		}
	}
}

func TestSubjects(t *testing.T) {
	artifact := []byte("artifact")
	c, err := ArtifactBytes(artifact).read(false, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	right, wrong := fmt.Sprintf("%x", c.digests[crypto.SHA256]), fmt.Sprintf("%x", sha256.Sum256(nil))
	statement := func(digests string) *Envelope {
		return &Envelope{PayloadType: inTotoPayload, Payload: []byte(
			`{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{` + digests + `}}]}`)}
	}
	for digests, ok := range map[string]bool{
		`"sha256":"` + right + `"`:                          true,
		`"sha256":"` + wrong + `"`:                          false,
		`"sha256":"` + right + `","sha512":"00"`:            false,
		`"md5":"00"`:                                        false,
		`"sha256":"` + right + `","sha256":"` + wrong + `"`: false,
	} {
		if _, err := envelopeNames(statement(digests), c, policy.Limits{}); (err == nil) != ok {
			t.Errorf("%s: %v", digests, err)
		}
	}
	if _, err := envelopeNames(&Envelope{PayloadType: "text/plain", Payload: artifact}, c, policy.Limits{}); err != nil {
		t.Error(err)
	}
	if _, err := envelopeNames(&Envelope{PayloadType: "text/plain", Payload: []byte("x")}, c, policy.Limits{}); err == nil {
		t.Error("another payload accepted")
	}
}

func FuzzParseBundle(f *testing.F) {
	for _, name := range fixtures {
		f.Add(read(f, name, "bundle.sigstore.json"))
	}
	base := load(f, "happy-path-v0.3")
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := ParseBundle(data, policy.Limits{MaxContentSize: 1 << 20})
		if err != nil {
			return
		}
		r, err := b.Verify(ArtifactBytes(base.artifact), &base.options)
		if err == nil && (r.Result(CheckSignature).Status != Passed || r.Result(CheckCertificate).Status != Passed) {
			t.Fatal("verified without its checks")
		}
	})
}

func FuzzParseTrustedRoot(f *testing.F) {
	f.Add(read(f, "public-good.json"))
	f.Add(read(f, "rekor2-happy-path", "trusted_root.json"))
	f.Fuzz(func(t *testing.T, data []byte) {
		root, err := ParseTrustedRoot(data, policy.Limits{MaxContentSize: 1 << 20})
		if err == nil && root == nil {
			t.Fatal("no root and no error")
		}
	})
}

func FuzzCheckpoint(f *testing.F) {
	for _, name := range []string{"happy-path-v0.3", "rekor2-checkpoint-two-sigs-from-origin"} {
		f.Add(load(f, name).bundle.LogEntries[0].Proof.Checkpoint)
	}
	f.Fuzz(func(t *testing.T, envelope string) {
		c, err := parseCheckpoint(envelope)
		if err == nil && !strings.HasPrefix(envelope, string(c.text)) {
			t.Fatal("signed text is not the start of the note")
		}
	})
}

func FuzzLogEntry(f *testing.F) {
	for _, name := range fixtures {
		e := load(f, name).bundle.LogEntries[0]
		f.Add(e.Kind, e.Version, e.Body)
	}
	f.Fuzz(func(t *testing.T, kind, version string, body []byte) {
		_ = checkBody(&LogEntry{Kind: kind, Version: version, Body: body},
			&signed{payload: []byte{}}, policy.Limits{})
	})
}

func FuzzCertificateTimestamps(f *testing.F) {
	leaf, err := parseCertificates(load(f, "happy-path-v0.3").bundle.Certificates)
	if err != nil {
		f.Fatal(err)
	}
	ext, _ := leaf[0].Extension(oidSCTList)
	f.Add(ext.Value, leaf[0].RawTBS)
	f.Fuzz(func(t *testing.T, list, tbs []byte) {
		_, _ = parseSCTList(list)
		_, _ = precertificate(tbs)
	})
}

// The report tells an attestation from a signature of the artifact.
func TestReportPredicate(t *testing.T) {
	for name, want := range map[string]string{"happy-path-intoto-in-dsse-v3": inTotoPayload, "happy-path-v0.3": ""} {
		r, err := load(t, name).verify()
		if err != nil {
			t.Fatal(err)
		}
		if r.PayloadType != want || (r.PredicateType != "") != (want != "") {
			t.Errorf("%s: payload type %q, predicate type %q", name, r.PayloadType, r.PredicateType)
		}
	}
}
