package validate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"runtime"
	"strings"
	"testing"
	"time"

	our "recursiveai.org/go/onecrypto/pkix"
)

// scanned is the list of a made-up authority with one entry for each serial
// number, every third one lifting a hold.
func scanned(t testing.TB, serials []*big.Int) *our.CRL {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var entries []x509.RevocationListEntry
	for i, s := range serials {
		reason := 1
		if i%3 == 2 {
			reason = 8 // removeFromCRL
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: now, ReasonCode: reason})
	}
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: "CA"}, SubjectKeyId: []byte{1}, KeyUsage: x509.KeyUsageCRLSign}
	raw, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: entries,
	}, issuer, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := our.ParseCRL(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// revokedByEntries is listsAsRevoked over the parsed entries.
func revokedByEntries(c *our.CRL, issuer our.Name, serial *big.Int) bool {
	for e := range c.Entries() {
		if e.SerialNumber.Cmp(serial) != 0 ||
			e.Issuer == nil && !c.Issuer.Match(issuer) || e.Issuer != nil && !namesContain(e.Issuer, issuer) {
			continue
		}
		if r, has, err := e.Reason(); err != nil || !has || r.String() != "removeFromCRL" {
			return true
		}
	}
	return false
}

func TestListsAsRevoked(t *testing.T) {
	var serials []*big.Int
	for _, v := range []int64{1, 127, 0, 128, 255, 256, 32767, 32768, 65535} {
		serials = append(serials, big.NewInt(v))
	}
	serials = append(serials, new(big.Int).Lsh(big.NewInt(1), 159))
	c := scanned(t, serials)
	for i, s := range serials {
		if got := listsAsRevoked(c, c.Issuer, s); got != (i%3 != 2) {
			t.Error(s, got)
		}
		if listsAsRevoked(c, our.Name{}, s) {
			t.Error(s, "under another issuer")
		}
	}
	for _, v := range []int64{2, -1, -128, 129, 1 << 40} {
		if listsAsRevoked(c, c.Issuer, big.NewInt(v)) {
			t.Error(v, "is not listed")
		}
	}
}

// forged is a list of the given authority, signed by a key nobody knows, with
// the entries as they are.
func forged(t *testing.T, name string, entries []x509.RevocationListEntry) *our.CRL {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := range entries {
		entries[i].RevocationTime = now
	}
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: name}, SubjectKeyId: []byte{1}, KeyUsage: x509.KeyUsageCRLSign}
	raw, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: entries,
	}, issuer, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := our.ParseCRL(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Whoever wrote a list chooses how long its names are, so they are not matched
// again for every entry about the serial number asked for.
func TestListsAsRevokedMatchesNamesOnce(t *testing.T) {
	serial := big.NewInt(5)
	ca := scanned(t, []*big.Int{big.NewInt(1)}).Issuer
	repeated := func() []x509.RevocationListEntry {
		entries := make([]x509.RevocationListEntry, 1000)
		for i := range entries {
			entries[i] = x509.RevocationListEntry{SerialNumber: serial, ReasonCode: 8} // removeFromCRL
		}
		return entries
	}
	// A certificateIssuer with a long name, which carries on to the end.
	other, err := asn1.Marshal(pkix.Name{CommonName: strings.Repeat("x", 20_000)}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	names, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: other}})
	if err != nil {
		t.Fatal(err)
	}
	carried := repeated()
	carried[0].ExtraExtensions = []pkix.Extension{{Id: oidCertIssuer, Critical: true, Value: names}}
	for what, c := range map[string]*our.CRL{
		"a padded issuer name": forged(t, "CA"+strings.Repeat(" ", 20_000), repeated()),
		"a certificate issuer": forged(t, "CA", carried),
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		claimed := listsAsRevoked(c, ca, serial)
		runtime.ReadMemStats(&after)
		if n := after.TotalAlloc - before.TotalAlloc; claimed || n > 4<<20 {
			t.Errorf("%s: claimed %v, %d bytes allocated", what, claimed, n)
		}
	}
}

// The scan agrees with the parsed entries on any list that parses.
func FuzzListsAsRevoked(f *testing.F) {
	f.Add(scanned(f, []*big.Int{big.NewInt(5), big.NewInt(200), big.NewInt(7)}).Raw, []byte{200})
	f.Fuzz(func(t *testing.T, data, number []byte) {
		c, err := our.ParseCRL(data, nil)
		if err != nil {
			return
		}
		serial := new(big.Int).SetBytes(number)
		if got, want := listsAsRevoked(c, c.Issuer, serial), revokedByEntries(c, c.Issuer, serial); got != want {
			t.Errorf("%v: %v, want %v", serial, got, want)
		}
	})
}
