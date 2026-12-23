package ades

import (
	"crypto/sha256"
	"testing"
	"time"
)

// Each name a manifest lists is looked up without going through all entries:
// with hostile manifests and a container of many entries, that would be the
// product of the two. The entries here are in the index and not in the list, so
// that a look through the list finds nothing.
func TestASiCManifestLookups(t *testing.T) {
	sum := sha256.Sum256(nil)
	o := (&VerifyOptions{Time: time.Now()}).clone()
	given, err := callerEvidence(&o)
	if err != nil {
		t.Fatal(err)
	}
	w := &containerWork{a: &ASiC{}, files: map[string][]byte{"a": nil, "token.tst": nil}, opts: o, given: given,
		proven: map[string]time.Time{}, archiveTokens: map[string]bool{}, res: &ASiCResult{}}
	w.budget = newBudget(&w.opts)
	manifest := &ASiCManifest{Objects: []ASiCObject{{Name: "a", DigestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256", Digest: sum[:]}}}
	matched, problem, err := w.check(manifest)
	if err != nil || problem != "" || len(matched) != 1 {
		t.Error("a listed file:", matched, problem, err)
	}
	w.a.Files = []ASiCFile{{Name: latestArchive, Data: []byte(
		`<a:ASiCManifest xmlns:a="http://uri.etsi.org/02918/v1.2.1#" xmlns:d="http://www.w3.org/2000/09/xmldsig#"><a:SigReference URI="token.tst"/>` +
			`<a:DataObjectReference URI="a"><d:DigestMethod Algorithm="x"/><d:DigestValue>AAAA</d:DigestValue></a:DataObjectReference></a:ASiCManifest>`)}}
	if err := w.archives(); err != nil {
		t.Fatal(err)
	}
	// The token the manifest names is found, and judged.
	if len(w.res.ArchiveTimestamps) != 1 {
		t.Error("the token was not looked up")
	}
}
