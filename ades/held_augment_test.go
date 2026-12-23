package ades_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/ades"
)

func TestASiCAugmentChangedFile(t *testing.T) {
	p := newPKI(t)
	ctx := context.Background()
	a := newContainer(t, twoFiles)
	if err := a.SignCAdES(ctx, nil, p.cms(), nil); err != nil {
		t.Fatal(err)
	}
	setFile(a, "a.txt", []byte("changed"))
	before, _ := a.File("META-INF/signature001.p7s")
	err := a.Augment(ctx, ades.LevelLT, &ades.AugmentOptions{Timestamper: p.tsa, Validation: *p.trust()})
	after, _ := a.File("META-INF/signature001.p7s")
	if !errors.Is(err, onecrypto.ErrTampered) || !bytes.Equal(before, after) {
		t.Error(err)
	}
}
