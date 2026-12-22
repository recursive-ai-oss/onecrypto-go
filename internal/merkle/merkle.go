// Package merkle keeps enough of a binary hash tree to give authentication
// paths without rebuilding it each time.
//
// A tree of height h is split at h/2. The levels from there to the root are
// kept, and of the levels below only the subtree that holds the last leaf
// asked for. Signing leaves in order therefore computes each leaf about twice
// over the life of the tree, and memory stays near the square root of its size.
package merkle

// Tree is not safe for concurrent use.
type Tree struct {
	height, split int
	leaf          func(index uint32) []byte
	node          func(height int, index uint32, left, right []byte) []byte
	top           [][][]byte // levels split to height
	low           [][][]byte // levels 0 to split of subtree number sub
	sub           uint32
}

// New computes the whole tree once. leaf returns leaf number index; node
// returns the parent at the given height (leaves are at height 0) and index
// within that height.
func New(height int, leaf func(uint32) []byte, node func(int, uint32, []byte, []byte) []byte) *Tree {
	t := &Tree{height: height, split: height / 2, leaf: leaf, node: node}
	roots := make([][]byte, 1<<(height-t.split))
	for i := range roots {
		levels := t.subtree(uint32(i))
		roots[i] = levels[t.split][0]
		if i == 0 {
			t.low = levels
		}
	}
	t.top = [][][]byte{roots}
	for h := t.split + 1; h <= height; h++ {
		t.top = append(t.top, t.parents(t.top[len(t.top)-1], h, 0))
	}
	return t
}

// parents returns the level above below. first is the index, within that
// level, of the first parent.
func (t *Tree) parents(below [][]byte, height int, first uint32) [][]byte {
	out := make([][]byte, len(below)/2)
	for i := range out {
		out[i] = t.node(height, first+uint32(i), below[2*i], below[2*i+1])
	}
	return out
}

func (t *Tree) subtree(sub uint32) [][][]byte {
	leaves := make([][]byte, 1<<t.split)
	for i := range leaves {
		leaves[i] = t.leaf(sub<<t.split + uint32(i))
	}
	levels := [][][]byte{leaves}
	for h := 1; h <= t.split; h++ {
		levels = append(levels, t.parents(levels[h-1], h, sub<<(t.split-h)))
	}
	return levels
}

// Root returns the root, which the caller must not change.
func (t *Tree) Root() []byte { return t.top[len(t.top)-1][0] }

// AppendPath appends the authentication path of leaf number index, from the
// leaf's sibling upwards.
func (t *Tree) AppendPath(dst []byte, index uint32) []byte {
	if sub := index >> t.split; sub != t.sub {
		t.low, t.sub = t.subtree(sub), sub
	}
	for h := range t.height {
		sibling := (index >> h) ^ 1
		if h < t.split {
			dst = append(dst, t.low[h][sibling-t.sub<<(t.split-h)]...)
		} else {
			dst = append(dst, t.top[h-t.split][sibling]...)
		}
	}
	return dst
}
