package pdf

// The work one call may do. Every element the package visits is charged, as
// often as it is visited, so that no product of two counts a file controls
// (pages times a shared array, signatures times locked names) can run away.

import (
	"context"
	"fmt"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onepdf"
)

// defaultMaxSteps is the budget when the caller names none.
const defaultMaxSteps = 1 << 26

type budget struct {
	ctx  context.Context
	left int
	tick int
	// err is why the work stopped: the context's error or the limit. Once set,
	// nothing more is visited, so every result must be checked against it.
	err error
}

func newBudget(ctx context.Context, steps int) *budget {
	if steps <= 0 {
		steps = defaultMaxSteps
	}
	return &budget{ctx: ctx, left: steps, err: ctx.Err()}
}

// charge counts n elements, and reports false when the work has to stop.
func (b *budget) charge(n int) bool {
	if b.err != nil {
		return false
	}
	if n > b.left {
		b.err = fmt.Errorf("pdf: the file takes too much work to analyse: %w", onecrypto.ErrLimit)
		return false
	}
	b.left -= n
	if b.tick += n; b.tick >= 1024 {
		b.tick = 0
		b.err = b.ctx.Err()
	}
	return b.err == nil
}

// step counts one element.
func (b *budget) step() bool { return b.charge(1) }

// list returns the elements of an array, or of the array a reference names, as
// stored. It returns nil when there is no budget left for them.
func (b *budget) list(d *onepdf.Document, o onepdf.Object) []onepdf.Object {
	a, ok := resolve(d, o).(*onepdf.Array)
	if !ok || !b.charge(a.Len()+1) {
		return nil
	}
	out := make([]onepdf.Object, a.Len())
	for i := range out {
		out[i] = a.Raw(i)
	}
	return out
}
