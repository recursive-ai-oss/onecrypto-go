package acme

import (
	"slices"
	"testing"
)

// RFC 8288 3.1: a relative link target is resolved against the resource.
func TestRelativeAlternateLinks(t *testing.T) {
	got := alternateLinks([]string{`</cert/2>;rel="alternate", <3>;rel="alternate"`,
		`<https://other.test/c>;rel="alternate"`, `</cert/1>;rel="alternate"`}, "https://ca.test/cert/1")
	want := []string{"https://ca.test/cert/2", "https://ca.test/cert/3", "https://other.test/c"}
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
}
