package xmltree

import (
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
)

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		`<?xml version="1.0" encoding="UTF-8"?><p:a xmlns:p="urn:p" Id="x"><!--c--><?t d?><![CDATA[y]]>&amp;<b c='&#x41;'/></p:a>`,
		"\xff\xfe<\x00a\x00/\x00>\x00",
		`<?xml version="1.0" encoding="ISO-8859-1"?><a xml:base="../">` + "\xa9</a>",
		`<a xmlns="urn:a" xmlns:b="urn:b" b:c="1"><d xmlns=""/></a>`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := Parse(data, testLimits)
		if err != nil {
			if !errors.Is(err, errs.ErrFormat) && !errors.Is(err, errs.ErrLimit) && !errors.Is(err, errs.ErrUnsupported) {
				t.Fatalf("error without a category: %v", err)
			}
			return
		}
		// What was accepted is accepted again, with the same shape.
		again, err := Parse(d.Source, testLimits)
		if err != nil {
			t.Fatalf("reparse: %v", err)
		}
		if again.Nodes != d.Nodes {
			t.Fatalf("%d nodes, then %d", d.Nodes, again.Nodes)
		}
		// A canonical document is its own canonical form.
		for _, a := range []Algorithm{C14N10, C14N11, Exclusive} {
			m := Method{Algorithm: a, Comments: true}
			budget := int64(1 << 22)
			out, err := d.Canonicalize(Subset{}, m, &budget)
			if err != nil {
				if !errors.Is(err, errs.ErrLimit) {
					t.Fatalf("canonicalize: %v", err)
				}
				continue
			}
			big := testLimits
			big.MaxSize = 1 << 23
			c, err := Parse(out, big)
			if errors.Is(err, errs.ErrLimit) {
				continue
			}
			if err != nil {
				t.Fatalf("canonical form %q: %v", out, err)
			}
			budget = 1 << 22
			if twice, err := c.Canonicalize(Subset{}, m, &budget); err == nil && string(twice) != string(out) {
				t.Fatalf("%q, then %q", out, twice)
			}
			for _, n := range d.IDs {
				budget = 1 << 22
				d.Canonicalize(Subset{Apex: n}, m, &budget)
			}
		}
	})
}
