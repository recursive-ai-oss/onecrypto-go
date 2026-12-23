package errs

import (
	"errors"
	"fmt"
	"io"
	"testing"
)

type hook struct{ error }

func (h hook) Unwrap() error { return h.error }

func TestAttempted(t *testing.T) {
	marked := Unattempted(io.ErrUnexpectedEOF)
	for _, err := range []error{
		marked,
		hook{marked},
		fmt.Errorf("token: %w", ErrKeyUnavailable),
		Unattempted(hook{marked}),
		errors.Join(io.ErrUnexpectedEOF, marked),
		Wrap(ErrKeyUnavailable, "dial", io.ErrUnexpectedEOF),
	} {
		after := Attempted(err)
		if errors.Is(after, ErrKeyUnavailable) || errors.Is(fmt.Errorf("again: %w", after), ErrKeyUnavailable) {
			t.Error("still marked:", after)
		}
		if after.Error() != err.Error() || errors.Is(err, io.ErrUnexpectedEOF) != errors.Is(after, io.ErrUnexpectedEOF) {
			t.Error("changed:", after)
		}
	}
	var h hook
	if !errors.As(Attempted(hook{marked}), &h) {
		t.Error("the type is lost")
	}
	if Attempted(nil) != nil || Attempted(io.EOF) != io.EOF {
		t.Error("an unmarked error changed")
	}
}
