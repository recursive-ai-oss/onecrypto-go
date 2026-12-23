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

// maxDecoded is the most one stream is decoded to.
const maxDecoded = 64 << 20

// decode runs the filters of s and charges for it: the stored bytes, what
// came out, and as much as a stream may hold when nothing did, since a failed
// decode may have done all of that work. Of several filters only the last
// output is seen, so each counts in full. ok is false when s did not decode or
// the work has to stop.
func (b *budget) decode(s *onepdf.Stream) (data []byte, ok bool) {
	cost := 1 + int(min(s.StoredLength()/readBytes, 1<<30))
	if n := len(s.Filters()); n > 1 {
		cost += min(n, 1<<10) * (maxDecoded / readBytes)
	}
	if !b.charge(cost) {
		return nil, false
	}
	data, err := s.DecodeContext(b.ctx)
	if b.err == nil {
		b.err = b.ctx.Err()
	}
	if err != nil {
		b.charge(maxDecoded / readBytes)
		return nil, false
	}
	return data, b.charge(len(data) / readBytes)
}

// What parsing costs, in steps. A file is parsed again for each signed
// revision, so this is what bounds many signatures over a large file.
const (
	// entryCost is for each object a revision lists, when it is opened.
	entryCost = 4
	// parseCost is for each object parsed to be compared.
	parseCost = 16
	// elementCost is for each element of an array in them.
	elementCost = 4
	// readBytes is how many bytes of a revision, when it is opened, and
	// parseBytes how many of a string or name in it, cost one step.
	readBytes  = 64
	parseBytes = 8
	// contentsBytes is the same for the Contents string of a signature, which
	// is decoded and kept.
	contentsBytes = 4
)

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
