package argon2

import (
	"errors"
	"math"
	"math/bits"
	"testing"
)

func TestMaxWork(t *testing.T) {
	// Each factor is within its default limit and the product is not. The
	// refusal comes before 2 GiB are allocated.
	for _, p := range []Params{
		{Passes: 5, Memory: 1 << 21, Lanes: 1},
		{Passes: 64, Memory: 1 << 21, Lanes: 1},
	} {
		err := Limits{}.check(nil, nil, &p, 32)
		var le *LimitError
		if !errors.As(err, &le) || !errors.Is(err, ErrLimit) {
			t.Fatalf("t=%d: got %v, want a LimitError", p.Passes, err)
		}
		if want := (LimitError{ID, "work", uint64(p.Passes) << 21, DefaultMaxWork}); *le != want {
			t.Errorf("got %+v, want %+v", *le, want)
		}
	}
	// The boundary itself is allowed.
	half := Params{Passes: 8, Memory: 1 << 20, Lanes: 1}
	if err := (Limits{}).check(nil, nil, &half, 32); err != nil {
		t.Errorf("8 passes over 1 GiB: %v", err)
	}
	atDefault := Params{Passes: 4, Memory: 1 << 21, Lanes: 1}
	err := Limits{}.check(nil, nil, &atDefault, 32)
	if bits.UintSize == 32 {
		// 2 GiB is one KiB more than a 32-bit system can address.
		var le *LimitError
		want := LimitError{ID, "memory", 1 << 21, uint64(math.MaxInt) / blockBytes}
		if !errors.As(err, &le) || *le != want {
			t.Errorf("4 passes over 2 GiB: %v, want %v", err, &want)
		}
	} else if err != nil {
		t.Errorf("4 passes over 2 GiB: %v", err)
	}
	l := Limits{MaxWork: 64}
	if _, err := l.Key(nil, nil, Params{Passes: 2, Memory: 32, Lanes: 1}, 32); err != nil {
		t.Errorf("at a lowered limit: %v", err)
	}
	if _, err := l.Key(nil, nil, Params{Passes: 3, Memory: 32, Lanes: 1}, 32); !errors.Is(err, ErrLimit) {
		t.Errorf("above a lowered limit: %v", err)
	}
}
