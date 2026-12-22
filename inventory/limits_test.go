package inventory

import (
	"archive/zip"
	"bytes"
	"context"
	"math"
	"strings"
	"testing"
)

// The largest limit means no limit, not an empty read.
func TestLargestLimits(t *testing.T) {
	dir := t.TempDir()
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	w, err := z.Create("key.pem")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(keyPEM(t, newECDSA(t), "")); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	put(t, dir, "a.zip", archive.Bytes())
	report, err := Scan(context.Background(), &Options{MaxMember: math.MaxInt64, MaxExpanded: math.MaxInt64,
		MaxRead: math.MaxInt64}, dir)
	if err != nil || len(report.Assets) != 1 {
		t.Fatal(report.Assets, report.Issues, err)
	}
}

// A new subkey as unprotected as the key it joins is still reported.
func TestRotateReportsUnencryptedSubkey(t *testing.T) {
	dir := t.TempDir()
	secret, _ := newPGPKey(t, "open")
	r := fix(t, Request{Verb: Rotate, Path: put(t, dir, "key.asc", secret)})
	if report := strings.Join(r.Report, "\n"); !strings.Contains(report, "unencrypted") {
		t.Fatal(report)
	}
}
