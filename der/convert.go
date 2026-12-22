package der

import "slices"

// FromBER rewrites the one BER element data holds with definite lengths in
// their shortest form and with constructed strings joined into primitive ones.
// Values are otherwise copied unchanged, so the result is DER only if the
// values and the order of every SET already were. A constructed string under an
// implicit tag stays constructed, because the encoding does not say what it is.
//
// The result is not the input: never verify a signature or a digest over it
// unless the format says to re-encode. The DER and CER options are ignored.
func (o Options) FromBER(data []byte) ([]byte, error) {
	o.DER, o.CER = false, false
	root, err := o.Decode(data)
	if err != nil {
		return nil, err
	}
	type level struct {
		e     Element
		rest  []byte
		start int // where its content begins in out
		n     int
	}
	var out []byte
	var stack []level
	// emit writes e whole, or opens a level for what is inside it.
	emit := func(e Element) error {
		switch {
		case !e.Constructed:
			out = append(AppendHeader(out, e.Class, e.Tag, false, len(e.Content)), e.Content...)
		case e.Class == ClassUniversal && e.Tag == TagBitString:
			bits, unused, err := e.BitString()
			if err != nil {
				return err
			}
			out = append(AppendHeader(out, e.Class, e.Tag, false, len(bits)+1), byte(unused))
			out = append(out, bits...)
		case e.Class == ClassUniversal && isString(e.Tag):
			v, err := e.join(nil)
			if err != nil {
				return err
			}
			out = append(AppendHeader(out, e.Class, e.Tag, false, len(v)), v...)
		default:
			if len(stack)+1 > o.maxDepth() {
				return errDepth
			}
			stack = append(stack, level{e: e, rest: e.Content, start: len(out)})
		}
		return nil
	}
	if err := emit(root); err != nil {
		return nil, err
	}
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if len(top.rest) == 0 {
			// The length is known only now, so the header goes in front of
			// the content already written. MaxDepth bounds how often the same
			// octets move.
			var h [16]byte
			out = slices.Insert(out, top.start, AppendHeader(h[:0], top.e.Class, top.e.Tag, true, len(out)-top.start)...)
			stack = stack[:len(stack)-1]
			continue
		}
		if top.n++; top.n > o.maxElements() {
			return nil, errElements
		}
		c, rest, err := o.parseAt(top.rest, len(stack))
		if err != nil {
			return nil, err
		}
		top.rest = rest
		if err := emit(c); err != nil {
			return nil, err
		}
	}
	return out, nil
}
