package ades_test

import (
	"strings"
	"testing"
)

// A time-stamp that cannot be read costs no canonicalization of what it would
// be over.
func TestUnreadableArchiveTimestampsAreCheap(t *testing.T) {
	p := newPKI(t)
	doc := p.sign(t, `<r><pad>`+strings.Repeat("a", 64<<10)+`</pad></r>`, nil)
	const stamp = `<x:ArchiveTimeStamp><x:EncapsulatedTimeStamp>AAAA</x:EncapsulatedTimeStamp></x:ArchiveTimeStamp>`
	stuffed := strings.Replace(string(doc), "</xades:QualifyingProperties>",
		`<x:UnsignedProperties xmlns:x="http://uri.etsi.org/01903/v1.3.2#"><x:UnsignedSignatureProperties>`+
			strings.Repeat(stamp, 32)+`</x:UnsignedSignatureProperties></x:UnsignedProperties></xades:QualifyingProperties>`, 1)
	o := p.trust()
	o.Limits.MaxDigested = 512 << 10
	if s, err := one(t, []byte(stuffed), o); err != nil || len(s.Timestamps) != 32 {
		t.Error(err)
	}
}
