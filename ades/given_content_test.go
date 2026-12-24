package ades_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
)

// Content supplied beside a signature that does not read it is an error, the
// same octets included, never something passed over.
func TestContentNeverPassedOver(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	o := func() *ades.AugmentOptions {
		return &ades.AugmentOptions{Timestamper: p.tsa, Validation: *p.trust()}
	}
	attached := p.cadesSign(t, invoice, nil)
	xades, err := ades.SignXAdES(ctx, []byte(invoice), p.signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, content := range [][]byte{[]byte("other"), []byte(invoice), {}} {
		opts := o()
		opts.Content = content
		for _, level := range []ades.Level{ades.LevelT, ades.LevelLT} {
			if out, err := ades.AugmentCAdES(ctx, attached, level, opts); out != nil || !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("CAdES %v with %q: %v", level, content, err)
			}
			if out, err := ades.AugmentXAdES(ctx, xades, level, opts); out != nil || !errors.Is(err, onecrypto.ErrFormat) {
				t.Errorf("XAdES %v with %q: %v", level, content, err)
			}
		}
	}

	a := newContainer(t, twoFiles[:1])
	if err := a.SignCAdES(ctx, nil, p.cms(), p.cadesOptions(ades.LevelB)); err != nil {
		t.Fatal(err)
	}
	before := slices.Clone(a.Files)
	unchanged := func() bool {
		return slices.EqualFunc(a.Files, before, func(x, y ades.ASiCFile) bool {
			return x.Name == y.Name && bytes.Equal(x.Data, y.Data)
		})
	}
	opts := o()
	opts.Content = []byte("other")
	for name, call := range map[string]func() error{
		"Augment":   func() error { return a.Augment(ctx, ades.LevelT, opts) },
		"Timestamp": func() error { return a.Timestamp(ctx, nil, opts) },
		"Archive":   func() error { return a.Archive(ctx, opts) },
	} {
		if err := call(); !errors.Is(err, onecrypto.ErrFormat) || !unchanged() {
			t.Error(name, err)
		}
	}

	// A signature file that holds its content is not one of a container.
	i := slices.IndexFunc(a.Files, func(f ades.ASiCFile) bool { return f.Name == a.Evidence()[0].File })
	a.Files[i].Data = attached
	before = slices.Clone(a.Files)
	if err := a.Augment(ctx, ades.LevelT, o()); !errors.Is(err, onecrypto.ErrFormat) || !unchanged() {
		t.Error("attached signature in a container:", err)
	}
}
