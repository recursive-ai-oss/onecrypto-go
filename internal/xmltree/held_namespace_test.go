package xmltree

import (
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
)

// Canonical XML 1.0 1.3: a relative namespace URI fails.
func TestRelativeNamespace(t *testing.T) {
	for _, doc := range []string{`<a xmlns="relative"/>`, `<a xmlns:p="../x"/>`} {
		if _, err := Parse([]byte(doc), testLimits); !errors.Is(err, errs.ErrFormat) {
			t.Errorf("%q: %v", doc, err)
		}
	}
}
