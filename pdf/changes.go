package pdf

// What was changed in a file after a signature. The signed revision is parsed
// from the signed bytes alone, and compared object by object with the file as
// it is now. What an object is, and so what may happen to it, is decided by the
// signed revision only: a later update cannot give an object another role. An
// object that matches no rule may not change.

import (
	"bytes"
	"context"
	"slices"

	"recursiveai.org/go/onepdf"
)

// ChangeKind says what a change touched.
type ChangeKind uint8

// The kinds of change.
const (
	ChangeOther ChangeKind = iota
	// ChangeContent is a change to pages or what they draw.
	ChangeContent
	ChangeForm
	ChangeSignature
	ChangeAnnotation
	// ChangeValidationData is a change to the document security store.
	ChangeValidationData
)

// String names the kind.
func (k ChangeKind) String() string {
	switch k {
	case ChangeContent:
		return "content"
	case ChangeForm:
		return "form"
	case ChangeSignature:
		return "signature"
	case ChangeAnnotation:
		return "annotation"
	case ChangeValidationData:
		return "validation data"
	}
	return "other"
}

// Change is one difference between a signed revision and the file.
type Change struct {
	// Object is the object number concerned, or 0.
	Object int
	Kind   ChangeKind
	// Allowed reports whether the signature permits the change.
	Allowed     bool
	Description string

	// needs is the signature dictionary that must verify, in the field needs
	// is for, for a change that shows something on a page to be allowed.
	needs, field int
}

// What an object is in the signed revision. The first assignment wins, and they
// are made from the strictest on.
type role uint8

const (
	roleNone role = iota
	roleContent
	roleCatalog
	roleForm
	roleFieldList
	rolePage
	roleAnnotList
	roleField
	roleAppearance
	roleAnnotation
	roleStore
	roleMetadata
	roleInfo
)

// Bounds on a comparison. A file over them counts as changed.
const (
	maxObjects = 1 << 19
	maxSteps   = 1 << 23
	maxChanges = 256
)

type fieldState struct {
	name              string
	signature, signed bool
}

type analysis struct {
	ctx context.Context
	// s is the signed revision and n the file as it is.
	s, n *onepdf.Document

	level int // certification level in force: 1 to 3, or 2 without one
	locks []*onepdf.Dict

	roles  map[int]role
	fields map[int]fieldState
	inS    map[int]bool
	// referenced holds the numbers some object of s refers to.
	referenced map[int]bool
	added      map[int]bool // fields and widgets already judged
	steps      int
	changes    []Change
	refused    *Change // the first change not allowed, kept past maxChanges
}

func (a *analysis) add(object int, kind ChangeKind, allowed bool, description string) {
	c := Change{Object: object, Kind: kind, Allowed: allowed, Description: description}
	a.record(c)
}

func (a *analysis) record(c Change) {
	if !c.Allowed && a.refused == nil {
		a.refused = &c
	}
	if len(a.changes) < maxChanges || c.needs != 0 {
		a.changes = append(a.changes, c)
	}
}

func (a *analysis) refuse(object int, kind ChangeKind, description string) {
	a.add(object, kind, false, description)
}

// step counts work, and reports false when there was too much.
func (a *analysis) step() bool {
	a.steps++
	return a.steps <= maxSteps
}

func lastRevision(d *onepdf.Document) onepdf.Revision {
	r := d.Revisions()
	return r[len(r)-1]
}

func object(d *onepdf.Document, n int) onepdf.Object {
	o, err := d.Object(n)
	if err != nil {
		return nil
	}
	return o
}

func resolve(d *onepdf.Document, o onepdf.Object) onepdf.Object {
	if r, ok := o.(onepdf.Ref); ok {
		v := object(d, r.Number)
		if e, known := d.XRef(r.Number); !known || e.Generation != r.Generation {
			return nil
		}
		return v
	}
	return o
}

func dictOf(o onepdf.Object) *onepdf.Dict {
	switch v := o.(type) {
	case *onepdf.Dict:
		return v
	case *onepdf.Stream:
		return v.Dict()
	}
	return nil
}

func raw(d *onepdf.Dict, key string) onepdf.Object {
	if d == nil {
		return nil
	}
	return d.Raw(key)
}

func nameOf(d *onepdf.Dict, key string) onepdf.Name {
	if d == nil {
		return ""
	}
	n, _ := d.Name(key)
	return n
}

// list returns the elements of an array, or of the array a reference names, as
// stored.
func list(d *onepdf.Document, o onepdf.Object) []onepdf.Object {
	a, ok := resolve(d, o).(*onepdf.Array)
	if !ok {
		return nil
	}
	out := make([]onepdf.Object, a.Len())
	for i := range out {
		out[i] = a.Raw(i)
	}
	return out
}

// children calls f for each value directly inside o.
func children(o onepdf.Object, f func(onepdf.Object)) {
	switch v := o.(type) {
	case *onepdf.Array:
		for _, x := range v.All() {
			f(x)
		}
	case *onepdf.Dict:
		for _, x := range v.All() {
			f(x)
		}
	case *onepdf.Stream:
		for _, x := range v.Dict().All() {
			f(x)
		}
	}
}

// equal compares two values: references by number and generation, dictionaries
// without regard to the order of keys, streams by dictionary and stored bytes.
func (a *analysis) equal(x, y onepdf.Object) bool {
	type pair struct{ x, y onepdf.Object }
	stack := []pair{{x, y}}
	for len(stack) > 0 {
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !a.step() {
			return false
		}
		switch v := p.x.(type) {
		case nil:
			if p.y != nil {
				return false
			}
		case *onepdf.Array:
			w, ok := p.y.(*onepdf.Array)
			if !ok || v.Len() != w.Len() {
				return false
			}
			for i := range v.Len() {
				stack = append(stack, pair{v.Raw(i), w.Raw(i)})
			}
		case *onepdf.Dict:
			w, ok := p.y.(*onepdf.Dict)
			if !ok || v.Len() != w.Len() {
				return false
			}
			for k, x := range v.All() {
				if !w.Has(k) {
					return false
				}
				stack = append(stack, pair{x, w.Raw(k)})
			}
		case *onepdf.Stream:
			w, ok := p.y.(*onepdf.Stream)
			if !ok || v.StoredLength() != w.StoredLength() {
				return false
			}
			rv, err := v.Raw()
			if err != nil {
				return false
			}
			rw, err := w.Raw()
			if err != nil || !bytes.Equal(rv, rw) {
				return false
			}
			stack = append(stack, pair{v.Dict(), w.Dict()})
		default:
			if p.x != p.y {
				return false
			}
		}
	}
	return true
}

// reach gives every object of s that o leads to the role r, unless it has one.
func (a *analysis) reach(o onepdf.Object, r role) {
	seen := map[int]bool{}
	stack := []onepdf.Object{o}
	for len(stack) > 0 && a.step() {
		o = stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if ref, ok := o.(onepdf.Ref); ok {
			if seen[ref.Number] {
				continue
			}
			seen[ref.Number] = true
			v := object(a.s, ref.Number)
			// A page or a field reached from here is not drawn by it.
			if d := dictOf(v); d != nil {
				switch nameOf(d, "Type") {
				case "Page", "Pages", "Catalog":
					continue
				}
			}
			a.assign(ref.Number, r)
			o = v
		}
		children(o, func(x onepdf.Object) { stack = append(stack, x) })
	}
}

func (a *analysis) assign(n int, r role) {
	if _, ok := a.roles[n]; !ok {
		a.roles[n] = r
	}
}

func (a *analysis) assignRef(o onepdf.Object, r role) {
	if ref, ok := o.(onepdf.Ref); ok {
		a.assign(ref.Number, r)
	}
}

// pages returns the leaf and the inner nodes of the page tree of s.
func (a *analysis) pages(catalog *onepdf.Dict) (leaves, nodes []onepdf.Object) {
	stack := []onepdf.Object{raw(catalog, "Pages")}
	seen := map[onepdf.Object]bool{}
	for len(stack) > 0 && a.step() {
		o := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if ref, ok := o.(onepdf.Ref); ok {
			if seen[ref] {
				continue
			}
			seen[ref] = true
		}
		d := dictOf(resolve(a.s, o))
		if d == nil {
			continue
		}
		if d.Has("Kids") {
			nodes = append(nodes, o)
			stack = append(stack, list(a.s, d.Raw("Kids"))...)
		} else {
			leaves = append(leaves, o)
		}
	}
	return leaves, nodes
}

// classify assigns a role to the objects of the signed revision.
func (a *analysis) classify() {
	trailer := lastRevision(a.s).Trailer()
	catalog := a.s.Catalog()
	leaves, nodes := a.pages(catalog)

	// First everything that is drawn.
	var annots []onepdf.Object
	for _, p := range nodes {
		a.assignRef(p, roleContent)
		a.reach(raw(dictOf(resolve(a.s, p)), "Resources"), roleContent)
	}
	for _, p := range leaves {
		d := dictOf(resolve(a.s, p))
		a.reach(raw(d, "Contents"), roleContent)
		a.reach(raw(d, "Resources"), roleContent)
		annots = append(annots, list(a.s, raw(d, "Annots"))...)
	}
	for _, x := range annots {
		d := dictOf(resolve(a.s, x))
		if d != nil && nameOf(d, "Subtype") != "Widget" {
			a.reach(raw(d, "AP"), roleContent)
		}
	}

	a.assignRef(trailer.Raw("Root"), roleCatalog)
	formValue := raw(catalog, "AcroForm")
	a.assignRef(formValue, roleForm)
	form := dictOf(resolve(a.s, formValue))
	a.assignRef(raw(form, "Fields"), roleFieldList)
	for _, p := range leaves {
		a.assignRef(p, rolePage)
		a.assignRef(raw(dictOf(resolve(a.s, p)), "Annots"), roleAnnotList)
	}

	// The fields, and the appearances of those not signed.
	type node struct {
		o     onepdf.Object
		state fieldState
	}
	var stack []node
	for _, o := range list(a.s, raw(form, "Fields")) {
		stack = append(stack, node{o: o})
	}
	var appearances []onepdf.Object
	seen := map[onepdf.Object]bool{}
	for len(stack) > 0 && a.step() {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		ref, indirect := x.o.(onepdf.Ref)
		if indirect {
			if seen[ref] {
				continue
			}
			seen[ref] = true
		}
		d := dictOf(resolve(a.s, x.o))
		if d == nil {
			continue
		}
		state := x.state
		if t, ok := d.Text("T"); ok {
			if state.name != "" {
				state.name += "."
			}
			state.name += t.Text()
			if len(state.name) > 1024 {
				state.name = state.name[:1024]
			}
		}
		if ft := nameOf(d, "FT"); ft != "" {
			state.signature = ft == "Sig"
		}
		if d.Has("V") {
			state.signed = true
		}
		if indirect {
			a.assign(ref.Number, roleField)
			a.fields[ref.Number] = state
		}
		if !(state.signature && state.signed) {
			appearances = append(appearances, d.Raw("AP"))
		}
		for _, k := range list(a.s, d.Raw("Kids")) {
			stack = append(stack, node{k, state})
		}
	}
	for _, x := range appearances {
		a.reach(x, roleAppearance)
	}
	for _, x := range annots {
		d := dictOf(resolve(a.s, x))
		if d != nil && nameOf(d, "Subtype") != "Widget" {
			a.assignRef(x, roleAnnotation)
		}
	}
	a.reach(raw(catalog, "DSS"), roleStore)
	a.assignRef(raw(catalog, "Metadata"), roleMetadata)
	a.assignRef(trailer.Raw("Info"), roleInfo)
}

// certification returns the level a DocMDP transform of the signature
// dictionary sets, or 0.
func certification(d *onepdf.Document, sig *onepdf.Dict) int {
	level := 0
	for _, t := range transforms(d, sig, "DocMDP") {
		p := int(t.IntOr("P", 2))
		if p < 1 || p > 3 {
			p = 1
		}
		if level == 0 || p < level {
			level = p
		}
	}
	return level
}

func transforms(d *onepdf.Document, sig *onepdf.Dict, method onepdf.Name) []*onepdf.Dict {
	var out []*onepdf.Dict
	if sig == nil {
		return nil
	}
	for i, r := range list(d, sig.Raw("Reference")) {
		ref := dictOf(resolve(d, r))
		if i < 64 && ref != nil && nameOf(ref, "TransformMethod") == method {
			if p := ref.Dict("TransformParams"); p != nil {
				out = append(out, p)
			} else {
				out = append(out, onepdf.NewDict())
			}
		}
	}
	return out
}

// permissions reads what the signatures of the signed revision permit.
func (a *analysis) permissions() {
	a.level = 0
	lower := func(p int) {
		if p > 0 && (a.level == 0 || p < a.level) {
			a.level = p
		}
	}
	lower(certification(a.s, a.s.Catalog().Dict("Perms").Dict("DocMDP")))
	if form := a.s.Form(); form != nil {
		seen := 0
		for f := range form.All() {
			if f.Kind() != onepdf.FieldSignature {
				continue
			}
			v, ok := f.RawValue().(*onepdf.Dict)
			if !ok || !a.step() || seen == 4096 {
				continue
			}
			seen++
			lower(certification(a.s, v))
			if l := f.Dict().Dict("Lock"); l != nil {
				a.locks = append(a.locks, l)
				if p := int(l.IntOr("P", 0)); p >= 1 && p <= 3 {
					lower(p)
				}
			}
			a.locks = append(a.locks, transforms(a.s, v, "FieldMDP")...)
		}
	}
	if a.level == 0 {
		a.level = 2
	}
}

// locked reports whether a field lock (ISO 32000-2 12.7.5.5) covers name.
func (a *analysis) locked(name string) bool {
	for _, l := range a.locks {
		var listed bool
		for i, x := range list(a.s, l.Raw("Fields")) {
			if s, ok := x.(onepdf.String); ok && i < 4096 {
				f := s.Text()
				listed = listed || f == name || len(name) > len(f) && name[:len(f)] == f && name[len(f)] == '.'
			}
		}
		switch nameOf(l, "Action") {
		case "Include":
			if listed {
				return true
			}
		case "Exclude":
			if !listed {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// compare returns the changes made to the signed revision s in the file n. The
// second result is the first change that is not allowed.
func compare(ctx context.Context, s, n *onepdf.Document) ([]Change, *Change, error) {
	a := &analysis{
		ctx: ctx, s: s, n: n,
		roles: map[int]role{}, fields: map[int]fieldState{},
		inS: map[int]bool{}, referenced: map[int]bool{}, added: map[int]bool{},
	}
	if err := a.run(); err != nil {
		return nil, nil, err
	}
	if a.steps > maxSteps {
		a.refuse(0, ChangeOther, "the later changes are too large to compare")
	}
	return a.changes, a.refused, nil
}

func numbers(d *onepdf.Document) []int {
	var out []int
	for n := range lastRevision(d).Objects() {
		out = append(out, n)
		if len(out) > maxObjects {
			break
		}
	}
	return out
}

func (a *analysis) run() error {
	before, after := numbers(a.s), numbers(a.n)
	if len(before) > maxObjects || len(after) > maxObjects {
		a.refuse(0, ChangeOther, "the file has too many objects to compare")
		return nil
	}
	sTrailer, nTrailer := lastRevision(a.s).Trailer(), lastRevision(a.n).Trailer()
	if raw(sTrailer, "Root") != raw(nTrailer, "Root") {
		a.refuse(0, ChangeOther, "the document catalog was replaced")
	}
	if !a.equal(raw(sTrailer, "Encrypt"), raw(nTrailer, "Encrypt")) {
		a.refuse(0, ChangeOther, "the encryption of the file changed")
	}
	for _, n := range before {
		a.inS[n] = true
	}
	// What the signed revision refers to.
	note := func(o onepdf.Object) {
		stack := []onepdf.Object{o}
		for len(stack) > 0 && a.step() {
			o = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if ref, ok := o.(onepdf.Ref); ok {
				a.referenced[ref.Number] = true
				continue
			}
			children(o, func(x onepdf.Object) { stack = append(stack, x) })
		}
	}
	for i, n := range before {
		if i%256 == 0 {
			if err := a.ctx.Err(); err != nil {
				return err
			}
		}
		note(object(a.s, n))
	}
	note(raw(sTrailer, "Root"))
	note(raw(sTrailer, "Info"))

	a.permissions()
	a.classify()

	present := map[int]bool{}
	for _, n := range after {
		present[n] = true
		// A reference that led nowhere when it was signed must still do so.
		if !a.inS[n] && a.referenced[n] {
			a.refuse(n, ChangeContent, "an object the signed revision refers to was supplied afterwards")
		}
	}
	for i, n := range before {
		if i%256 == 0 {
			if err := a.ctx.Err(); err != nil {
				return err
			}
		}
		if !present[n] {
			a.deleted(n)
			continue
		}
		if a.same(n) {
			continue
		}
		a.changed(n)
	}
	return nil
}

// same reports whether object n is what it was.
func (a *analysis) same(n int) bool {
	x, ok := a.s.XRef(n)
	y, ok2 := a.n.XRef(n)
	if !ok || !ok2 || x.Generation != y.Generation {
		return false
	}
	// The signed revision is the start of the file, so the same place holds
	// the same bytes; an object in an object stream is where its stream is.
	if x == y {
		if x.Kind == onepdf.EntryInUse {
			return true
		}
		if x.Kind == onepdf.EntryCompressed {
			c, ok := a.s.XRef(x.Container)
			d, ok2 := a.n.XRef(x.Container)
			if ok && ok2 && c == d {
				return true
			}
		}
	}
	p, err := a.s.Object(n)
	q, err2 := a.n.Object(n)
	return err == nil && err2 == nil && a.equal(p, q)
}

func (a *analysis) structural(n int) bool {
	s, ok := object(a.s, n).(*onepdf.Stream)
	if !ok {
		return false
	}
	t := nameOf(s.Dict(), "Type")
	return t == "XRef" || t == "ObjStm"
}

func (a *analysis) deleted(n int) {
	switch r := a.roles[n]; {
	case r == roleStore:
		a.add(n, ChangeValidationData, true, "validation data removed")
	case r == roleAnnotation:
		a.add(n, ChangeAnnotation, a.level == 3, "an annotation was deleted")
	case r == roleNone && !a.referenced[n] && a.structural(n):
	default:
		a.refuse(n, ChangeOther, "an object of the signed revision was deleted")
	}
}

// changed judges an object that was in the signed revision and differs.
func (a *analysis) changed(n int) {
	before, after := dictOf(object(a.s, n)), dictOf(object(a.n, n))
	switch a.roles[n] {
	case roleContent:
		a.refuse(n, ChangeContent, "page content or resources changed")
	case roleCatalog:
		a.catalogRule(n, before, after)
	case roleForm:
		a.formRule(n, before, after)
	case roleFieldList:
		a.fieldsRule(n, list(a.s, object(a.s, n)), list(a.n, object(a.n, n)))
	case rolePage:
		a.pageRule(n, before, after)
	case roleAnnotList:
		a.annotsRule(n, list(a.s, object(a.s, n)), list(a.n, object(a.n, n)))
	case roleField:
		a.fieldRule(n, before, after)
	case roleAppearance:
		a.add(n, ChangeForm, a.level >= 2 && len(a.locks) == 0, "the appearance of a form field changed")
	case roleAnnotation:
		a.add(n, ChangeAnnotation, a.level == 3, "an annotation changed")
	case roleStore:
		a.add(n, ChangeValidationData, true, "validation data changed")
	case roleMetadata:
		a.add(n, ChangeOther, true, "the document metadata changed")
	case roleInfo:
		a.add(n, ChangeOther, true, "the document information changed")
	default:
		if !a.referenced[n] && a.structural(n) {
			return
		}
		a.refuse(n, ChangeOther, "an object of the signed revision changed")
	}
}

// keys returns the keys whose values differ.
func (a *analysis) keys(before, after *onepdf.Dict) []string {
	var out []string
	for _, k := range before.Keys() {
		if !after.Has(k) || !a.equal(before.Raw(k), after.Raw(k)) {
			out = append(out, k)
		}
	}
	for _, k := range after.Keys() {
		if !before.Has(k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func orEmpty(d *onepdf.Dict) *onepdf.Dict {
	if d == nil {
		return onepdf.NewDict()
	}
	return d
}

func (a *analysis) catalogRule(n int, before, after *onepdf.Dict) {
	if before == nil || after == nil {
		a.refuse(n, ChangeOther, "the document catalog is not a dictionary")
		return
	}
	for _, k := range a.keys(before, after) {
		switch k {
		case "DSS":
			a.add(n, ChangeValidationData, true, "a document security store was added or changed")
		case "Extensions":
			a.add(n, ChangeOther, true, "the document's extensions changed")
		case "Version":
			_, ok := after.Raw(k).(onepdf.Name)
			a.add(n, ChangeOther, ok, "the document's version changed")
		case "Metadata":
			ref, ok := after.Raw(k).(onepdf.Ref)
			a.add(n, ChangeOther, ok && (!a.inS[ref.Number] || a.roles[ref.Number] == roleMetadata), "the document metadata was replaced")
		case "AcroForm":
			form := dictOf(resolve(a.n, after.Raw(k)))
			if form == nil {
				a.refuse(n, ChangeForm, "the form was removed")
				continue
			}
			a.formRule(n, orEmpty(dictOf(resolve(a.s, before.Raw(k)))), form)
		default:
			a.refuse(n, ChangeOther, "the catalog entry /"+k+" changed")
		}
	}
}

func (a *analysis) formRule(n int, before, after *onepdf.Dict) {
	if before == nil || after == nil {
		a.refuse(n, ChangeForm, "the form was replaced")
		return
	}
	for _, k := range a.keys(before, after) {
		switch k {
		case "Fields":
			a.fieldsRule(n, list(a.s, before.Raw(k)), list(a.n, after.Raw(k)))
		case "SigFlags":
			x, y := before.IntOr(k, 0), after.IntOr(k, 0)
			a.add(n, ChangeSignature, x&y == x, "the form's signature flags changed")
		case "DR":
			ok := a.gains(resolve(a.s, before.Raw(k)), resolve(a.n, after.Raw(k)), 3)
			a.add(n, ChangeForm, ok, "the form's default resources changed")
		default:
			a.refuse(n, ChangeForm, "the form entry /"+k+" changed")
		}
	}
}

// gains reports whether after holds everything before does, unchanged, and
// perhaps more, looking no deeper than depth dictionaries.
func (a *analysis) gains(before, after onepdf.Object, depth int) bool {
	y, ok := after.(*onepdf.Dict)
	if before == nil {
		return ok
	}
	x, ok2 := before.(*onepdf.Dict)
	if !ok || !ok2 {
		return false
	}
	for k, v := range x.All() {
		w := y.Raw(k)
		if a.equal(v, w) {
			continue
		}
		if depth == 0 || !a.gains(resolve(a.s, v), resolve(a.n, w), depth-1) {
			return false
		}
	}
	return true
}

// appended returns what after holds beyond before, and whether before is its
// beginning.
func (a *analysis) appended(before, after []onepdf.Object) ([]onepdf.Object, bool) {
	if len(before) > len(after) {
		return nil, false
	}
	for i := range before {
		if !a.equal(before[i], after[i]) {
			return nil, false
		}
	}
	return after[len(before):], true
}

func (a *analysis) fieldsRule(n int, before, after []onepdf.Object) {
	more, ok := a.appended(before, after)
	if !ok {
		a.refuse(n, ChangeForm, "a field was removed, replaced or reordered")
		return
	}
	for _, x := range more {
		a.newWidget(n, x, true)
	}
}

func (a *analysis) annotsRule(n int, before, after []onepdf.Object) {
	more, ok := a.appended(before, after)
	if !ok {
		a.refuse(n, ChangeAnnotation, "an annotation was removed, replaced or reordered")
		return
	}
	for _, x := range more {
		a.newWidget(n, x, false)
	}
}

func (a *analysis) pageRule(n int, before, after *onepdf.Dict) {
	if before == nil || after == nil {
		a.refuse(n, ChangeContent, "a page was replaced")
		return
	}
	for _, k := range a.keys(before, after) {
		switch k {
		case "Annots":
			a.annotsRule(n, list(a.s, before.Raw(k)), list(a.n, after.Raw(k)))
		default:
			a.refuse(n, ChangeContent, "the page entry /"+k+" changed")
		}
	}
}

// visible reports whether a widget with this dictionary shows something.
func visible(d *onepdf.Document, widget *onepdf.Dict) bool {
	r := list(d, widget.Raw("Rect"))
	if len(r) != 4 {
		return true
	}
	var v [4]float64
	for i, x := range r {
		switch n := resolve(d, x).(type) {
		case onepdf.Int:
			v[i] = float64(n)
		case onepdf.Real:
			v[i] = float64(n)
		default:
			return true
		}
	}
	return v[0] != v[2] && v[1] != v[3]
}

// signatureValue returns the signature dictionary that v names when it is new,
// and whether it is a document time-stamp.
func (a *analysis) signatureValue(v onepdf.Object) (number int, stamp, ok bool) {
	ref, isRef := v.(onepdf.Ref)
	if !isRef || a.inS[ref.Number] {
		return 0, false, false
	}
	d := dictOf(resolve(a.n, ref))
	if d == nil || !d.Has("ByteRange") {
		return 0, false, false
	}
	return ref.Number, nameOf(d, "SubFilter") == "ETSI.RFC3161", true
}

// newSignature judges a signature put into a signature field.
func (a *analysis) newSignature(object int, widget *onepdf.Dict, value onepdf.Object) {
	number, stamp, ok := a.signatureValue(value)
	c := Change{Object: object, Kind: ChangeSignature, Description: "a signature was added"}
	switch {
	case !ok:
		c.Description = "a signature field was given something that is not a new signature"
	case a.level < 2 && !stamp:
		c.Description = "a signature was added to a document certified against changes"
	case visible(a.n, widget):
		c.Allowed, c.needs, c.field = a.level >= 2, number, object
	default:
		c.Allowed = true
	}
	a.record(c)
}

// newWidget judges an entry appended to the fields of the form or to the
// annotations of a page. All that may be added at any level below 3 is a
// signature field.
func (a *analysis) newWidget(parent int, x onepdf.Object, field bool) {
	ref, isRef := x.(onepdf.Ref)
	d := dictOf(resolve(a.n, x))
	if !isRef || a.inS[ref.Number] || d == nil {
		// An unsigned field or widget of the signed revision may be listed
		// where it was not yet.
		a.refuse(parent, ChangeAnnotation, "an existing or direct object was added to a list")
		return
	}
	widget := nameOf(d, "Subtype") == "Widget"
	signature := nameOf(d, "FT") == "Sig"
	if !signature || !widget {
		if field || widget || signature {
			a.refuse(ref.Number, ChangeForm, "a form field other than a signature widget was added")
			return
		}
		a.add(ref.Number, ChangeAnnotation, a.level == 3, "an annotation was added")
		return
	}
	if a.added[ref.Number] {
		return
	}
	a.added[ref.Number] = true
	switch {
	case d.Has("A") || d.Has("AA") || d.Has("Kids") || d.Has("Parent"):
		a.refuse(ref.Number, ChangeSignature, "a signature field with actions or relatives was added")
	case d.Has("V"):
		a.newSignature(ref.Number, d, d.Raw("V"))
	default:
		a.add(ref.Number, ChangeSignature, a.level >= 2 && !visible(a.n, d), "an empty signature field was added")
	}
}

// fieldRule judges a changed field or widget dictionary of the signed revision.
func (a *analysis) fieldRule(n int, before, after *onepdf.Dict) {
	state := a.fields[n]
	if before == nil || after == nil {
		a.refuse(n, ChangeForm, "a field was replaced")
		return
	}
	if state.signature && state.signed {
		a.refuse(n, ChangeSignature, "a signed signature field changed")
		return
	}
	allowed := []string{"V", "AP", "AS", "M", "RV", "I"}
	if state.signature {
		allowed = []string{"V", "AP", "AS", "M", "F", "Rect", "Lock"}
	}
	for _, k := range a.keys(before, after) {
		if !slices.Contains(allowed, k) {
			a.refuse(n, ChangeForm, "the field entry /"+k+" changed")
			return
		}
	}
	switch {
	case a.locked(state.name):
		a.refuse(n, ChangeForm, "a locked field changed")
	case state.signature && after.Has("V"):
		a.newSignature(n, after, after.Raw("V"))
	case state.signature:
		a.refuse(n, ChangeSignature, "an empty signature field changed")
	default:
		a.add(n, ChangeForm, a.level >= 2, "a form field was filled in")
	}
}
