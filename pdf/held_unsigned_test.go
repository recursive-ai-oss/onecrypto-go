package pdf_test

import (
	"context"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto/ades"
	"recursiveai.org/go/onecrypto/pdf"
)

// There is nothing to augment in a file without a signature.
func TestAugmentUnsigned(t *testing.T) {
	p := newParty(t)
	_, err := pdf.Augment(context.Background(), plain(), ades.LevelT, &pdf.AugmentOptions{Timestamper: p.stamps})
	if !errors.Is(err, pdf.ErrUnsupportedFile) {
		t.Error("unsigned:", err)
	}
}
