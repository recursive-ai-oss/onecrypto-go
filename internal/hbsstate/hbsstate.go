// Package hbsstate reserves the one-time leaves of stateful hash-based keys.
package hbsstate

import (
	"recursiveai.org/go/onecrypto/internal/errs"
)

// The errors of signing with state.
var (
	ErrExhausted = errs.New(errs.ErrLimit, "onecrypto: the key has no one-time signatures left")
	ErrState     = errs.New(errs.ErrPolicy, "onecrypto: the signature state cannot be relied on")
)

// Store has the method set of lms.Store, which documents it.
type Store interface {
	Load() (owner [32]byte, next uint64, err error)
	CompareAndSwap(owner [32]byte, old, next uint64) (bool, error)
}

// attempts bounds the retries after a lost compare-and-swap. Each loss means
// another signer advanced the store, so only a broken store reaches it.
const attempts = 1 << 16

// Reserver hands out the leaves of one key, each at most once. It is not safe
// for concurrent use.
type Reserver struct {
	store    Store
	owner    [32]byte
	capacity uint64
	// Batch is the number of leaves reserved at a time.
	Batch uint64
	// next to end are reserved and unused.
	next, end uint64
}

// New returns a Reserver for the key named owner with capacity leaves.
func New(store Store, owner [32]byte, capacity uint64) *Reserver {
	return &Reserver{store: store, owner: owner, capacity: capacity, Batch: 1}
}

// load returns the first leaf nobody has reserved.
func (r *Reserver) load() (uint64, error) {
	if r.store == nil {
		return 0, errs.Wrap(ErrState, "onecrypto: no state store", nil)
	}
	owner, next, err := r.store.Load()
	if err != nil {
		return 0, errs.Wrap(ErrState, "onecrypto: reading the signature state", err)
	}
	if owner != ([32]byte{}) && owner != r.owner {
		return 0, errs.Wrap(ErrState, "onecrypto: the signature state belongs to another key", nil)
	}
	// A store that moved backwards was restored from a copy or replaced.
	if next < r.end {
		return 0, errs.Wrap(ErrState, "onecrypto: the signature state went backwards", nil)
	}
	return next, nil
}

// advance moves the store to to(stored value), which must not be lower. It
// returns the old and new values once the store holds the new one.
func (r *Reserver) advance(to func(uint64) (uint64, error)) (old, next uint64, err error) {
	for range attempts {
		old, err = r.load()
		if err != nil {
			return 0, 0, err
		}
		next, err = to(old)
		if err != nil {
			return 0, 0, err
		}
		ok, err := r.store.CompareAndSwap(r.owner, old, next)
		if err != nil {
			return 0, 0, errs.Wrap(ErrState, "onecrypto: writing the signature state", err)
		}
		if ok {
			return old, next, nil
		}
	}
	return 0, 0, errs.Wrap(ErrState, "onecrypto: the signature state never accepted an update", nil)
}

// Take returns a leaf that is durably reserved and will not be returned again,
// by this Reserver or any other on the same store.
func (r *Reserver) Take() (uint64, error) {
	if r.next >= r.end {
		old, next, err := r.advance(func(old uint64) (uint64, error) {
			if old >= r.capacity {
				return 0, ErrExhausted
			}
			return old + min(max(r.Batch, 1), r.capacity-old), nil
		})
		if err != nil {
			return 0, err
		}
		r.next, r.end = old, next
	}
	leaf := r.next
	r.next++
	return leaf, nil
}

// Skip makes sure no leaf below min is reserved again.
func (r *Reserver) Skip(minimum uint64) error {
	if minimum > r.capacity {
		return errs.New(errs.ErrFormat, "onecrypto: state is beyond the key's capacity")
	}
	_, _, err := r.advance(func(old uint64) (uint64, error) { return max(old, minimum), nil })
	if err == nil && r.next < minimum {
		r.next = min(minimum, r.end)
	}
	return err
}

// Unreserved returns the store's first unreserved leaf, at most the capacity.
func (r *Reserver) Unreserved() (uint64, error) {
	next, err := r.load()
	return min(next, r.capacity), err
}

// Remaining returns the number of signatures left to this Reserver.
func (r *Reserver) Remaining() (uint64, error) {
	next, err := r.Unreserved()
	if err != nil {
		return 0, err
	}
	left := r.capacity - next
	if r.end > r.next {
		left += r.end - r.next
	}
	return left, nil
}
