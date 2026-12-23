package pdf

// The default resources of a form (ISO 32000-2 12.7.3, Table 224, entry DR).
// A viewer looks up there what a default appearance names (12.7.4.3), and what
// an appearance stream names without defining it, so what a later update does
// to them can change what a signed page shows.
//
// Every entry of the signed revision must stay what it was, all the way down.
// A new entry must have a name that nothing signed is waiting for. While a
// viewer may draw a signed field itself, nothing at all may be added.

import (
	"bytes"

	"recursiveai.org/go/onepdf"
)

// leftNames are the resource names that the signed revision uses without
// defining them.
type leftNames struct {
	// drawn holds those that an appearance or a viewer looks up, da those that
	// a default appearance of a form field names.
	drawn, da map[onepdf.Name]bool
	// unknown is set when something signed could not be read, so that any name
	// may be waited for.
	unknown bool
	// viewer is set when the viewer may draw a signed field itself, with what
	// it takes from the resources at its own choice.
	viewer bool
}

// defaultResources reports whether the change of the form's DR entry, from
// before in the signed revision to after in the file, leaves what is signed
// looking the same.
func (a *analysis) defaultResources(before, after onepdf.Object) bool {
	old, isDict := resolve(a.s, before).(*onepdf.Dict)
	if !isDict {
		if resolve(a.s, before) != nil {
			return a.identical(before, after)
		}
		if resolve(a.n, after) != nil && a.viewerDraws() {
			return false
		}
		old = onepdf.NewDict()
	}
	now, isDict := resolve(a.n, after).(*onepdf.Dict)
	if !isDict {
		return old.Len() == 0 && resolve(a.n, after) == nil
	}
	if !a.charge(old.Len() + now.Len()) {
		return false
	}
	for category, v := range old.All() {
		if !now.Has(category) || isReference(v) != isReference(now.Raw(category)) {
			return false
		}
		names, isDict := resolve(a.s, v).(*onepdf.Dict)
		if !isDict {
			if !a.identical(v, now.Raw(category)) {
				return false
			}
			continue
		}
		held, isDict := resolve(a.n, now.Raw(category)).(*onepdf.Dict)
		if !isDict || !a.charge(names.Len()) {
			return false
		}
		for name, entry := range names.All() {
			if !held.Has(name) || !a.identical(entry, held.Raw(name)) {
				return false
			}
		}
	}
	for category, v := range now.All() {
		if !old.Has(category) && a.viewerDraws() {
			return false
		}
		held, isDict := resolve(a.n, v).(*onepdf.Dict)
		if !isDict {
			continue
		}
		known, _ := resolve(a.s, old.Raw(category)).(*onepdf.Dict)
		if !a.charge(held.Len()) {
			return false
		}
		for _, name := range held.Keys() {
			if (known == nil || !known.Has(name)) && (a.viewerDraws() || !a.mayName(onepdf.Name(category), onepdf.Name(name))) {
				return false
			}
		}
	}
	return a.err == nil
}

func isReference(o onepdf.Object) bool {
	_, ok := o.(onepdf.Ref)
	return ok
}

// viewerDraws reports whether a viewer may draw a signed field itself.
func (a *analysis) viewerDraws() bool {
	if a.left == nil {
		a.readLeftNames()
	}
	return a.left.viewer
}

// mayName reports whether a default resource may be added under the name.
func (a *analysis) mayName(category, name onepdf.Name) bool {
	// Adding resources is part of adding a signature.
	if a.level < 2 {
		return false
	}
	switch {
	// ISO 32000-2 8.6.5.6: these replace the device colour spaces that
	// content selects without naming them.
	case category == "ColorSpace" && (name == "DefaultGray" || name == "DefaultRGB" || name == "DefaultCMYK"):
		return false
	// Viewers encode the text of a field with this one.
	case category == "Encoding" && name == "PDFDocEncoding" && a.typed:
		return false
	}
	if a.left == nil {
		a.readLeftNames()
	}
	// Signing programs add a font that the default appearance of a signature
	// field names. A signature field is drawn from its appearance stream alone,
	// so that is accepted where the signed revision has no other field.
	return !a.left.unknown && !a.left.drawn[name] && !(a.typed && a.left.da[name])
}

// identical compares a value of the signed revision with one of the file,
// following references on both sides. A direct value and a reference are not
// the same, whatever the reference leads to. It reports false when the budget
// ran out.
func (a *analysis) identical(x, y onepdf.Object) bool {
	type pair struct{ x, y onepdf.Object }
	type refs struct{ x, y onepdf.Ref }
	seen := map[refs]bool{}
	stack := []pair{{x, y}}
	for len(stack) > 0 {
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !a.step() {
			return false
		}
		r, isRef := p.x.(onepdf.Ref)
		q, isRef2 := p.y.(onepdf.Ref)
		if isRef != isRef2 {
			return false
		}
		if isRef {
			if seen[refs{r, q}] {
				continue
			}
			seen[refs{r, q}] = true
		}
		switch v := resolve(a.s, p.x).(type) {
		case nil:
			if resolve(a.n, p.y) != nil {
				return false
			}
		case *onepdf.Array:
			w, ok := resolve(a.n, p.y).(*onepdf.Array)
			if !ok || v.Len() != w.Len() || !a.charge(v.Len()) {
				return false
			}
			for i := range v.Len() {
				stack = append(stack, pair{v.Raw(i), w.Raw(i)})
			}
		case *onepdf.Dict:
			w, ok := resolve(a.n, p.y).(*onepdf.Dict)
			if !ok || v.Len() != w.Len() || !a.charge(v.Len()) {
				return false
			}
			for k, x := range v.All() {
				if !w.Has(k) {
					return false
				}
				stack = append(stack, pair{x, w.Raw(k)})
			}
		case *onepdf.Stream:
			w, ok := resolve(a.n, p.y).(*onepdf.Stream)
			if !ok || v.StoredLength() != w.StoredLength() || !a.charge(int(min(v.StoredLength()/64, 1<<30))) {
				return false
			}
			rv, err := v.Raw()
			if err != nil || !a.identicalBytes(rv, w) {
				return false
			}
			stack = append(stack, pair{v.Dict(), w.Dict()})
		case onepdf.Ref:
			// An object that is only a reference to another is not followed.
			return false
		default:
			if !a.charge(length(v)/64) || v != resolve(a.n, p.y) {
				return false
			}
		}
	}
	return true
}

func (a *analysis) identicalBytes(x []byte, s *onepdf.Stream) bool {
	y, err := s.Raw()
	return err == nil && bytes.Equal(x, y)
}

// readLeftNames collects the names that the signed revision leaves to the
// default resources: those of the default appearances, those that appearance
// streams use and do not define. It also finds whether the viewer may draw a
// field itself: a widget with a box, of a field other than a signature field,
// in a form with NeedAppearances (ISO 32000-2 Table 224) or without an
// appearance for what it shows.
func (a *analysis) readLeftNames() {
	left := &leftNames{drawn: map[onepdf.Name]bool{}, da: map[onepdf.Name]bool{}}
	a.left = left
	form := dictOf(resolve(a.s, raw(a.s.Catalog(), "AcroForm")))
	need, _ := resolve(a.s, raw(form, "NeedAppearances")).(onepdf.Bool)
	// Streams already read, and objects already gone into.
	seen := map[onepdf.Ref]bool{}
	var appearances []onepdf.Object
	var stack []onepdf.Object
	for _, n := range a.before {
		stack = append(stack[:0], object(a.s, n))
		for len(stack) > 0 && a.step() {
			o := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if _, ok := o.(onepdf.Ref); ok {
				continue
			}
			a.children(o, func(x onepdf.Object) { stack = append(stack, x) })
			d := dictOf(o)
			if d == nil {
				continue
			}
			if !left.viewer && nameOf(d, "Subtype") == "Widget" && d.Has("Rect") && !invisible(a.s, d) {
				kind := a.fieldType(d)
				left.viewer = kind != "Sig" && (bool(need) || !a.hasAppearance(d, kind))
			}
			if d.Has("DA") {
				// An annotation other than a widget is drawn with its own.
				to := left.da
				if t := nameOf(d, "Subtype"); t != "" && t != "Widget" {
					to = left.drawn
				}
				switch s := resolve(a.s, d.Raw("DA")).(type) {
				case onepdf.String:
					a.daNames([]byte(s), to)
				case nil:
				default:
					left.unknown = true
				}
			}
			if ap, ok := a.followed(d.Raw("AP"), left).(*onepdf.Dict); ok {
				for _, key := range []string{"N", "R", "D"} {
					v := ap.Raw(key)
					if states, ok := a.followed(v, left).(*onepdf.Dict); ok && a.charge(states.Len()) {
						for _, s := range states.All() {
							appearances = append(appearances, s)
						}
						continue
					}
					appearances = append(appearances, v)
				}
			}
		}
	}
	// An appearance, and every form and pattern it can draw; then those that
	// the default resources hold, which an appearance can draw by name.
	drawn := len(appearances)
	appearances = append(appearances, raw(form, "DR"))
	for i, ap := range appearances {
		if _, ok := a.followed(ap, left).(*onepdf.Stream); !ok && i < drawn {
			continue
		}
		stack = append(stack[:0], ap)
		top := i < drawn
		for len(stack) > 0 && a.step() && !left.unknown {
			o := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if ref, ok := o.(onepdf.Ref); ok {
				if seen[ref] {
					top = false
					continue
				}
				seen[ref] = true
				o = a.followed(ref, left)
			}
			if s, ok := o.(*onepdf.Stream); ok {
				d := s.Dict()
				if top || nameOf(d, "Subtype") == "Form" || d.Has("PatternType") {
					a.contentNames(s, left)
				}
			}
			top = false
			if d := dictOf(o); d != nil {
				// The glyphs of a Type 3 font (ISO 32000-2 9.6.4) may use
				// names in ways that are not followed here.
				if nameOf(d, "Subtype") == "Type3" {
					left.unknown = true
				}
				switch nameOf(d, "Type") {
				case "Page", "Pages", "Catalog":
					continue
				}
			}
			a.children(o, func(x onepdf.Object) { stack = append(stack, x) })
		}
	}
	if a.err != nil {
		left.unknown = true
	}
}

// fieldType returns the FT of a widget's field, its own or inherited
// (ISO 32000-2 Table 226).
func (a *analysis) fieldType(d *onepdf.Dict) onepdf.Name {
	seen := map[onepdf.Ref]bool{}
	for d != nil && a.step() {
		if t := nameOf(d, "FT"); t != "" {
			return t
		}
		next := d.Raw("Parent")
		for p, ok := next.(onepdf.Ref); ok && a.step(); p, ok = next.(onepdf.Ref) {
			if seen[p] {
				return ""
			}
			seen[p] = true
			next = resolve(a.s, p)
		}
		d = dictOf(next)
	}
	return ""
}

// hasAppearance reports whether the widget of a field of the type given, of
// the signed revision, brings what it shows: a normal appearance that is a
// stream, or has one for the state the widget is in. A button's for Off may be
// left out (ISO 32000-2 12.7.5.2.3), and then nothing is shown.
func (a *analysis) hasAppearance(widget *onepdf.Dict, kind onepdf.Name) bool {
	ap, _ := resolve(a.s, widget.Raw("AP")).(*onepdf.Dict)
	switch n := resolve(a.s, raw(ap, "N")).(type) {
	case *onepdf.Stream:
		return true
	case *onepdf.Dict:
		state := nameOf(widget, "AS")
		if state == "" {
			return false
		}
		if !n.Has(string(state)) {
			return kind == "Btn" && state == "Off" && n.Len() > 0
		}
		_, ok := resolve(a.s, n.Raw(string(state))).(*onepdf.Stream)
		return ok
	}
	return false
}

// followed resolves o in the signed revision. An object that is only a
// reference to another is not gone into, which leaves what it draws unknown.
func (a *analysis) followed(o onepdf.Object, left *leftNames) onepdf.Object {
	v := resolve(a.s, o)
	if isReference(v) {
		left.unknown = true
	}
	return v
}

// daNames adds every name in a default appearance.
func (a *analysis) daNames(da []byte, to map[onepdf.Name]bool) {
	if !a.charge(len(da) / 16) {
		return
	}
	s := &scanner{b: da}
	for s.skipSpace(); s.p < len(s.b); s.skipSpace() {
		switch c := s.b[s.p]; {
		case c == '/':
			to[onepdf.Name(s.name())] = true
		case c == '(' || c == '<' && !s.has("<<"):
			if !s.skipString() {
				a.left.unknown = true
				return
			}
		case isDelimiter(c):
			s.p++
		default:
			s.word()
		}
	}
}

// resourceOperators are the operators whose operand names a resource (ISO
// 32000-2 Annex A), with the category it is looked up in and the position of
// the name counted from the operator.
var resourceOperators = map[string]struct {
	category string
	back     int
}{
	"Tf": {"Font", 2}, "Do": {"XObject", 1}, "gs": {"ExtGState", 1}, "sh": {"Shading", 1},
	"cs": {"ColorSpace", 1}, "CS": {"ColorSpace", 1}, "scn": {"Pattern", 1}, "SCN": {"Pattern", 1},
	"BDC": {"Properties", 1}, "DP": {"Properties", 1},
}

// contentNames adds the names that a content stream uses and its own resources
// do not define. What cannot be read for certain, inline images included,
// leaves the names unknown.
func (a *analysis) contentNames(stream *onepdf.Stream, left *leftNames) {
	content, ok := a.decode(stream)
	if !ok || !a.charge(len(content)/16) {
		left.unknown = true
		return
	}
	resources, _ := resolve(a.s, stream.Dict().Raw("Resources")).(*onepdf.Dict)
	defined := func(category string, name onepdf.Name) bool {
		if resources == nil {
			return false
		}
		d, _ := resolve(a.s, resources.Raw(category)).(*onepdf.Dict)
		return d != nil && d.Has(string(name))
	}
	// The last two operands, "" for one that is not a name.
	var operands [2]string
	push := func(name string) { operands[0], operands[1] = operands[1], name }
	s := &scanner{b: content}
	for s.skipSpace(); s.p < len(s.b); s.skipSpace() {
		switch c := s.b[s.p]; {
		case c == '/':
			push(s.name())
		case s.has("<<") || s.has(">>"):
			s.p += 2
			push("")
		case c == '(' || c == '<':
			if !s.skipString() {
				left.unknown = true
				return
			}
			push("")
		case c == '[' || c == ']':
			s.p++
			push("")
		case isDelimiter(c):
			left.unknown = true
			return
		default:
			w := string(s.word())
			if op, ok := resourceOperators[w]; ok {
				name := onepdf.Name(operands[2-op.back])
				switch {
				case name == "":
				case op.category == "ColorSpace" && (name == "DeviceGray" || name == "DeviceRGB" || name == "DeviceCMYK" || name == "Pattern"):
				case !defined(op.category, name):
					left.drawn[name] = true
				}
			}
			if w == "BI" {
				left.unknown = true
				return
			}
			if w != "" && (w[0] >= '0' && w[0] <= '9' || w[0] == '+' || w[0] == '-' || w[0] == '.' || w == "true" || w == "false" || w == "null") {
				push("")
			} else {
				operands = [2]string{}
			}
		}
	}
}
