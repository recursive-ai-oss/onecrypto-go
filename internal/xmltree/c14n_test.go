package xmltree

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
)

func canonical(t *testing.T, doc string, s func(*Document) Subset, m Method) string {
	t.Helper()
	d, err := Parse([]byte(doc), testLimits)
	if err != nil {
		t.Fatal(err)
	}
	var set Subset
	if s != nil {
		set = s(d)
	}
	budget := int64(1 << 20)
	out, err := d.Canonicalize(set, m, &budget)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestW3CExamples(t *testing.T) {
	data, err := os.ReadFile("testdata/w3c-c14n10.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples []struct{ Section, Input, Canonical, Commented string }
	if err := json.Unmarshal(data, &examples); err != nil {
		t.Fatal(err)
	}
	if len(examples) != 5 {
		t.Fatalf("%d examples", len(examples))
	}
	for _, e := range examples {
		// Canonical XML 1.1 has the same examples.
		for _, a := range []Algorithm{C14N10, C14N11} {
			if got := canonical(t, e.Input, nil, Method{Algorithm: a}); got != e.Canonical {
				t.Errorf("%s:\n%q\n%q", e.Section, got, e.Canonical)
			}
			if e.Commented != "" {
				if got := canonical(t, e.Input, nil, Method{Algorithm: a, Comments: true}); got != e.Commented {
					t.Errorf("%s commented:\n%q\n%q", e.Section, got, e.Commented)
				}
			}
		}
	}
}

// The node-set of examples 3.7 (Canonical XML 1.0) and 3.8 (1.1): e1, its
// children but text and e2, and the subtree of e3.
func exampleSet(d *Document) Subset {
	e1 := d.Root.Children[1]
	e2 := e1.Children[1]
	e3 := e2.Children[1]
	return Subset{Omit: func(n *Node) bool {
		return n != e1 && !n.Within(e3) && (n.Parent != e1 || n.Kind == TextNode || n == e2)
	}}
}

func TestW3CDocumentSubsets(t *testing.T) {
	// 3.7, with the attribute default of its DTD written out.
	const doc37 = `<doc xmlns="http://www.ietf.org" xmlns:w3c="http://www.w3.org">
   <e1>
      <e2 xmlns="" xml:space="preserve">
         <e3 id="E3"/>
      </e2>
   </e1>
</doc>`
	want := `<e1 xmlns="http://www.ietf.org" xmlns:w3c="http://www.w3.org"><e3 xmlns="" id="E3" xml:space="preserve"></e3></e1>`
	if got := canonical(t, doc37, exampleSet, Method{Algorithm: C14N10}); got != want {
		t.Errorf("3.7: %s", got)
	}
	// 3.8. The printed result gives e3 the base "something/bar/foo", which its
	// own rule does not: only e2 is left out next to e3, so bar/ and foo join,
	// and e1 still carries something/else.
	const doc38 = `<doc xmlns="http://www.ietf.org" xmlns:w3c="http://www.w3.org" xml:base="something/else">
   <e1>
      <e2 xmlns="" xml:id="abc" xml:base="bar/" xml:space="preserve">
         <e3 id="E3" xml:base="foo"/>
      </e2>
   </e1>
</doc>`
	want = `<e1 xmlns="http://www.ietf.org" xmlns:w3c="http://www.w3.org" xml:base="something/else"><e3 xmlns="" id="E3" xml:base="bar/foo" xml:space="preserve"></e3></e1>`
	if got := canonical(t, doc38, exampleSet, Method{Algorithm: C14N11}); got != want {
		t.Errorf("3.8: %s", got)
	}
}

// Exclusive XML Canonicalization, section 2.2.
func TestExclusiveEnveloping(t *testing.T) {
	const elem = `<n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"/></n1:elem2>`
	first := `<n0:local xmlns:n0="foo:bar" xmlns:n3="ftp://example.org">` + elem + `</n0:local>`
	second := `<n2:pdu xmlns:n1="http://example.com" xmlns:n2="http://foo.example" xml:lang="fr" xml:space="retain">` + elem + `</n2:pdu>`
	apex := func(d *Document) Subset { return Subset{Apex: d.Root.Children[0]} }
	for _, c := range []struct {
		doc  string
		a    Algorithm
		want string
	}{
		{first, C14N10, `<n1:elem2 xmlns:n0="foo:bar" xmlns:n1="http://example.net" xmlns:n3="ftp://example.org" xml:lang="en"><n3:stuff></n3:stuff></n1:elem2>`},
		{second, C14N10, `<n1:elem2 xmlns:n1="http://example.net" xmlns:n2="http://foo.example" xml:lang="en" xml:space="retain"><n3:stuff xmlns:n3="ftp://example.org"></n3:stuff></n1:elem2>`},
		{first, Exclusive, `<n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"></n3:stuff></n1:elem2>`},
		{second, Exclusive, `<n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"></n3:stuff></n1:elem2>`},
	} {
		if got := canonical(t, c.doc, apex, Method{Algorithm: c.a}); got != c.want {
			t.Errorf("%d:\n%s\n%s", c.a, got, c.want)
		}
	}
}

// The examples of Canonical XML 1.1 section 2.4.
func TestJoinURI(t *testing.T) {
	for _, c := range [][3]string{
		{"abc/", "../", ""},
		{"../", "../", "../../"},
		{"..", "..", "../../"},
		{"..", "x", "../x"},
		{"..", "../x", "../../x"},
		{"foo/bar", "../../x", "../x"},
		{"bar/", "foo", "bar/foo"},
		{"http://a/b/c/d;p?q", "g", "http://a/b/c/g"},
		{"http://a/b/c/d;p?q", "../../../g", "http://a/g"},
		{"http://a/b/c/d;p?q", "?y", "http://a/b/c/d;p?y"},
		{"http://a/b/c/d;p?q", "//g", "http://g"},
		{"http://a/b/c/d;p?q", "g:h", "g:h"},
		{"http://a", "g#s", "http://a/g"},
		{"a//b/c", "d", "a/b/d"},
		// An empty path keeps the path of the base as it is (RFC 3986
		// section 5.2.2), after the slash that a trailing ".." gets.
		{"a/..", "?q", "a/../?q"},
		{"//other/x", "./../../z", "//other/z"},
	} {
		if got := joinURI(c[0], c[1]); got != c[2] {
			t.Errorf("join(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

// Exclusive canonicalization repeats a namespace wherever it is used, so the
// output can grow far faster than the input.
func TestOutputBudget(t *testing.T) {
	doc := `<a xmlns:p="urn:` + strings.Repeat("x", 200) + `">` + strings.Repeat("<p:b/>", 1000) + `</a>`
	d, err := Parse([]byte(doc), testLimits)
	if err != nil {
		t.Fatal(err)
	}
	budget := int64(100_000)
	if _, err := d.Canonicalize(Subset{}, Method{Algorithm: Exclusive}, &budget); !errors.Is(err, errs.ErrLimit) {
		t.Fatal(err)
	}
}

// The table of the appendix of Canonical XML 1.1: its modification of Remove
// Dot Segments.
func TestRemoveDots(t *testing.T) {
	for _, row := range strings.Split(strings.TrimSpace(`
no/.././/pseudo-netpath/seg/file.ext pseudo-netpath/seg/file.ext
no/..//.///pseudo-netpath/seg/file.ext pseudo-netpath/seg/file.ext
yes/no//..//.///pseudo-netpath/seg/file.ext yes/pseudo-netpath/seg/file.ext
no/../yes yes
no/../yes/ yes/
no/../yes/no/.. yes/
../../no/../.. ../../../
no/../.. ../
no/.. -
no/../ -
/a/b/c/./../../g /a/g
mid/content=5/../6 mid/6
../../.. ../../../
no/../../ ../
..yes/..no/..no/..no/../../../..yes ..yes/..yes
..yes/..no/..no/..no/../../../..yes/ ..yes/..yes/
../.. ../../
../../../ ../../../
. -
./ -
./. -
//no/.. /
../../no/.. ../../
../../no/../ ../../
yes/no/../ yes/
yes/no/no/../.. yes/
yes/no/no/no/../../.. yes/
yes/no/../yes/no/no/../.. yes/yes/
yes/no/no/no/../../../yes yes/yes
yes/no/no/no/../../../yes/ yes/yes/
/no/../ /
/yes/no/../ /yes/
/yes/no/no/../.. /yes/
/yes/no/no/no/../../.. /yes/
../../..no/.. ../../
../../..no/../ ../../
..yes/..no/../ ..yes/
..yes/..no/..no/../.. ..yes/
..yes/...no/..no/..no/../../.. ..yes/
..yes/..no/../..yes/..no/..no/../.. ..yes/..yes/
/..no/../ /
/..yes/..no/../ /..yes/
/..yes/..no/..no/../.. /..yes/
/..yes/..no/..no/..no/../../.. /..yes/
/ /
/. /
/./ /
/./. /
/././ /
/.. /
/../.. /
/../../.. /
//.. /
//..//.. /
//..//..//.. /
/./.. /
/./.././.. /
/./.././.././.. /
.. ../
../ ../
`), "\n") {
		in, want, _ := strings.Cut(row, " ")
		if want == "-" {
			want = ""
		}
		if got := removeDots(in); got != want {
			t.Errorf("removeDots(%q) = %q, want %q", in, got, want)
		}
	}
}

// A listed prefix is declared where its binding changes, and only there.
func TestExclusivePrefixList(t *testing.T) {
	const doc = `<a xmlns="urn:d" xmlns:p="urn:p" xmlns:q="urn:q"><b><c xmlns:p="urn:2"><d/></c><e xmlns=""><f xmlns:p="urn:p"/></e></b></a>`
	apex := func(d *Document) Subset { return Subset{Apex: d.Root.Children[0]} }
	got := canonical(t, doc, apex, Method{Algorithm: Exclusive, Prefixes: []string{"p", "", "none"}})
	const want = `<b xmlns="urn:d" xmlns:p="urn:p"><c xmlns:p="urn:2"><d></d></c><e xmlns=""><f></f></e></b>`
	if got != want {
		t.Errorf("\n%s\n%s", got, want)
	}
}
