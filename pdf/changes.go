package pdf

// What was changed in a file after a signature. The signed revision is parsed
// from the signed bytes alone, and compared object by object with the file as
// it is now. What an object is, and so what may happen to it, is decided by the
// signed revision only: a later update cannot give an object another role. An
// object that matches no rule may not change.

import (
	"bytes"
	"slices"
	"strings"
	"unicode"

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
	// Allowed reports whether the signature, and the options of the call,
	// permit the change.
	Allowed bool
	// Visible reports that the change may alter what a page shows.
	Visible bool
	// Unchecked reports a visible change of a kind the document permits, what
	// it shows being something that couldn't be checked: a ticked box or
	// chosen radio button, a new value for a field that already had one, an
	// added note or highlight. It is set with and without
	// [ChangeOptions.AllowUncheckedVisibleContent]; Allowed says whether the
	// change is accepted.
	Unchecked   bool
	Description string

	// needs is the signature dictionary that must verify, in the field needs
	// is for, for a change that shows something on a page to be allowed.
	needs, field int
}

// ChangeOptions says which changes made after signing are accepted beyond the
// ones that cannot alter what a page shows and the signatures of signers the
// caller trusts. The zero value accepts none. Whatever it accepts is still
// listed in [Signature.Changes].
//
// A visible signature of a trusted signer is accepted wherever on a page it
// is, and no option restricts that: whoever the caller trusts can cover the
// page, and the earlier signatures stay valid. Some changes that ISO 32000-2
// permits are refused all the same; the options say which.
type ChangeOptions struct {
	// AllowFormFilling says that filling in a form is wanted, where the
	// document's certification and field locks permit it (ISO 32000-2
	// Table 257 and 12.7.5.5). By itself it accepts one thing: a value, with
	// its appearance, put into a text or list field that was empty and showed
	// nothing when signed (a name, a number or an array is not empty). The
	// appearance is not held against the value: it can show anything inside
	// the field's rectangle.
	//
	// Viewers show the value of a field in every widget below it, over a value
	// of their own too. So a value set on a field fills in all of them: if one
	// may not be filled in, the change is refused, and if one showed a value,
	// the field counts as having had one. The same holds for all fields of one
	// full name, which are one field (12.7.4.2), however the name is written.
	// Where a field name is not a string of plain text, or is too long to
	// compare, no field is filled in.
	//
	// What it does not accept by itself, because what the page then shows
	// couldn't be checked: ticking a check box or choosing a radio button, and
	// a new value for a field that already had one. Those need
	// AllowUncheckedVisibleContent as well. Refused in every case: a change of
	// appearance without a change of value, and any change to a read-only
	// field, a locked field, a push button or an unsigned signature field.
	AllowFormFilling bool
	// AllowAnnotations says that annotations are wanted. By itself it accepts,
	// after a certification of level 3, added links without an appearance
	// whose border is given no width, which show nothing.
	//
	// Such a link can cover a whole page and lead to any web or mail address,
	// and whoever holds the signed file can add it, with no key. It is listed
	// in [Signature.Changes] as "a link was added": show that list to a person
	// before they follow links in the document. A link may go to a place in
	// the document or to an http, https or mailto address written in printable
	// ASCII without spaces. Any other address (a relative one too), a script,
	// further actions and other kinds of action are refused.
	//
	// An added note, highlight or other markup, which level 3 permits, shows
	// something that couldn't be checked and needs
	// AllowUncheckedVisibleContent as well. In a document that is not
	// certified only text markup (highlight, underline, strike-out, squiggly,
	// caret) and its pop-up can be accepted that way. A highlight or other
	// markup is drawn as its appearance says and can cover a whole page.
	//
	// An annotation that was there when the document was signed may change
	// only its dates and name, and may not be deleted, with any option. This
	// is judged on the file as it ends up: a change that a later revision
	// undoes is accepted.
	AllowAnnotations bool
	// AllowUncheckedVisibleContent accepts visible changes that the document
	// permits but whose looks couldn't be checked: those listed with
	// [Change.Unchecked] set. It does not say which kind of change is wanted:
	// a ticked box, a chosen radio button and a changed value also need
	// AllowFormFilling, and an added note or highlight also needs
	// AllowAnnotations.
	//
	// The risk: whoever holds the signed file, with no key, can then change
	// what such a field shows, or cover any part of a page with an annotation
	// where those are permitted, and the signature still verifies. Use it
	// only when a person is shown the list in [Signature.Changes] before
	// relying on the document.
	//
	// Judged on the file as it ends up, it never accepts what the document forbids (certification level, field
	// locks, read-only fields), a script or an action on an added note, a
	// change to an annotation that was there, a value of another type than the
	// field's, a value reached through a parent the form does not list the
	// field under, a change to page content, to what a page or a signed
	// appearance draws with or to existing default resources, a changed or
	// hidden signature field, or a result cut short by a limit.
	AllowUncheckedVisibleContent bool
	// MaxSteps bounds the work of one call, counted in steps: one for each
	// array or dictionary entry as often as it is read, and more for the
	// objects and bytes parsed each time a signed revision is read. Zero means
	// 1<<26, which lets a file of 100,000 small objects have twenty signatures and
	// stops a file of 400,000 objects after a few. A file over it is an error
	// matching onecrypto.ErrLimit.
	MaxSteps int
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
	// The roles below are given only to an object that nothing outside its
	// structure refers to: what something else reads as well may not change.
	roleAppearance
	roleAnnotation
	roleDSS
	roleStoreArray
	roleVRI
	roleVRIEntry
	roleStoreData
	roleMetadata
	roleInfo
)

func (r role) store() bool { return r >= roleDSS && r <= roleStoreData }

// Bounds on a comparison. A file over them counts as changed.
const (
	maxObjects = 1 << 19
	maxChanges = 256
	maxName    = 1024
)

// verdict is what the signed revision says of a change that shows something,
// whatever the caller asks for. The order is from the strictest on.
type verdict uint8

const (
	// refusedChange is never accepted.
	refusedChange verdict = iota
	// uncheckedChange is permitted, but what it shows cannot be checked.
	uncheckedChange
	// permittedChange is accepted when its kind is wanted.
	permittedChange
)

// fieldState is what a field or widget of the signed revision is, with what it
// inherits from its parents.
type fieldState struct {
	// name is the full name by the fields it is listed under, and parentName
	// by its /Parent, both as names are compared.
	name, parentName  string
	kind              onepdf.Name
	flags             int64
	signature, signed bool
	// held is set when the value, here or in a parent, was not empty, and
	// twice when the field is listed in more than one place.
	held, twice bool
	// over is set when a field or widget below this one shows a value, which
	// one set here takes the place of.
	over bool
	// blocked is set when a field or widget below this one may not be filled.
	blocked bool
	// filled reports that the value, here or in a parent, has changed.
	filled bool
}

// fieldLock is a field lock or FieldMDP transform (ISO 32000-2 12.7.5.5).
type fieldLock struct {
	action onepdf.Name
	names  map[string]bool
}

type analysis struct {
	*budget
	opts ChangeOptions
	// s is the signed revision and n the file as it is.
	s, n *onepdf.Document

	level int // certification level in force: 1 to 3, or 2 without one
	// uncertified is set when nothing states a level.
	uncertified bool
	locks       []fieldLock

	roles  map[int]role
	fields map[int]fieldState
	// fillable holds, for an appearance object, the strictest verdict on
	// redrawing it of the fields that draw it.
	fillable map[int]verdict
	inS      map[int]bool
	// referenced holds the numbers some object of s refers to.
	referenced map[int]bool
	// reached holds the objects already walked as page content.
	reached map[int]bool
	added   map[int]bool // fields and widgets already judged
	changes []Change
	refused *Change // the first change not allowed, kept past maxChanges

	// before holds the object numbers of s.
	before []int
	// typed is set when s has a field other than a signature field. names
	// holds the full names of its fields as they are compared, set for those
	// of signed signature fields.
	typed bool
	names map[string]bool
	// unsure is set when a field has a name that cannot be compared, so that
	// any two fields of s may be one.
	unsure bool
	// above keeps what a field and those over it give, so that no chain of
	// parents is read twice, however many fields lead into it.
	above map[onepdf.Ref]inherited
	// left is what s leaves to the default resources, read when first asked.
	left *leftNames
}

func (a *analysis) add(object int, kind ChangeKind, allowed bool, description string) {
	a.record(Change{Object: object, Kind: kind, Allowed: allowed, Description: description})
}

// show is add for a change that may alter what a page shows.
func (a *analysis) show(object int, kind ChangeKind, allowed bool, description string) {
	a.record(Change{Object: object, Kind: kind, Allowed: allowed, Visible: true, Description: description})
}

func (a *analysis) record(c Change) {
	if !c.Allowed && a.refused == nil {
		a.refused = &c
	}
	if len(a.changes) < maxChanges || c.needs != 0 {
		a.changes = append(a.changes, c)
	} else if (c.Unchecked || c.Kind == ChangeAnnotation) && c.Allowed && a.refused == nil {
		// What cannot be checked, and an annotation, such as an added link, is
		// accepted only if the caller can show it.
		c.Allowed, c.Description = false, "there are more changes than can be listed"
		a.refused = &c
	}
}

// judge records a change that shows something: wanted says whether the caller
// asks for changes of its kind.
func (a *analysis) judge(object int, kind ChangeKind, v verdict, wanted bool, description string) {
	allowed := wanted && (v == permittedChange || v == uncheckedChange && a.opts.AllowUncheckedVisibleContent)
	a.record(Change{Object: object, Kind: kind, Allowed: allowed, Visible: true, Unchecked: v == uncheckedChange, Description: description})
}

func (a *analysis) refuse(object int, kind ChangeKind, description string) {
	a.add(object, kind, false, description)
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

// children calls f for each value directly inside o, once there is budget for
// all of them.
func (a *analysis) children(o onepdf.Object, f func(onepdf.Object)) {
	switch v := o.(type) {
	case *onepdf.Array:
		if a.charge(v.Len()) {
			for _, x := range v.All() {
				f(x)
			}
		}
	case *onepdf.Dict:
		if a.charge(v.Len()) {
			for _, x := range v.All() {
				f(x)
			}
		}
	case *onepdf.Stream:
		a.children(v.Dict(), f)
	}
}

// equal compares two values: references by number and generation, dictionaries
// without regard to the order of keys, streams by dictionary and stored bytes.
// It reports false when the budget ran out.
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
			if !ok || v.Len() != w.Len() || !a.charge(v.Len()) {
				return false
			}
			for i := range v.Len() {
				stack = append(stack, pair{v.Raw(i), w.Raw(i)})
			}
		case *onepdf.Dict:
			w, ok := p.y.(*onepdf.Dict)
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
			w, ok := p.y.(*onepdf.Stream)
			if !ok || v.StoredLength() != w.StoredLength() || !a.charge(int(min(v.StoredLength()/64, 1<<30))) {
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
			// A long string costs as much each time it is compared.
			if !a.charge(length(p.x)/64) || p.x != p.y {
				return false
			}
		}
	}
	return true
}

// length is the length of a string or name, 0 for anything else.
func length(o onepdf.Object) int {
	switch v := o.(type) {
	case onepdf.String:
		return len(v)
	case onepdf.Name:
		return len(v)
	}
	return 0
}

// reach gives every object of s that o leads to the role of page content,
// unless it has a role.
func (a *analysis) reach(o onepdf.Object) {
	stack := []onepdf.Object{o}
	for len(stack) > 0 && a.step() {
		o = stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if ref, ok := o.(onepdf.Ref); ok {
			if a.reached[ref.Number] {
				continue
			}
			a.reached[ref.Number] = true
			v := object(a.s, ref.Number)
			// A page or a field reached from here is not drawn by it.
			if d := dictOf(v); d != nil {
				switch nameOf(d, "Type") {
				case "Page", "Pages", "Catalog":
					continue
				}
			}
			a.assign(ref.Number, roleContent)
			o = v
		}
		a.children(o, func(x onepdf.Object) { stack = append(stack, x) })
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
			stack = append(stack, a.list(a.s, d.Raw("Kids"))...)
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
		a.reach(raw(dictOf(resolve(a.s, p)), "Resources"))
	}
	// An array of annotations that many pages name is taken once.
	taken := map[onepdf.Ref]bool{}
	for _, p := range leaves {
		d := dictOf(resolve(a.s, p))
		a.reach(raw(d, "Contents"))
		a.reach(raw(d, "Resources"))
		x := raw(d, "Annots")
		if ref, ok := x.(onepdf.Ref); ok {
			if taken[ref] {
				a.step()
				continue
			}
			taken[ref] = true
		}
		annots = append(annots, a.list(a.s, x)...)
	}
	for _, x := range annots {
		d := dictOf(resolve(a.s, x))
		if d != nil && nameOf(d, "Subtype") != "Widget" {
			a.reach(raw(d, "AP"))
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

	x := exclusive{a: a, inside: map[int]int{}, wanted: map[int]role{}, seen: map[int]bool{}}
	a.formFields(&x, form, annots)
	for _, o := range annots {
		d := dictOf(resolve(a.s, o))
		if d != nil && nameOf(d, "Subtype") != "Widget" {
			a.assignRef(o, roleAnnotation)
		}
	}
	x.store(catalog)
	x.follow(raw(catalog, "Metadata"), roleMetadata)
	x.follow(trailer.Raw("Info"), roleInfo)
	x.assign(trailer)
}

// formFields walks the field tree of s: what each field is, and which objects
// make up its appearances. annots are the annotations of its pages.
func (a *analysis) formFields(x *exclusive, form *onepdf.Dict, annots []onepdf.Object) {
	type node struct {
		o     onepdf.Object
		state fieldState
		// parent is the position of the parent in tree, or -1.
		parent int
	}
	// tree holds the fields, each after its parent, and position where the
	// indirect ones are.
	type entry struct {
		state          fieldState
		number, parent int
	}
	var tree []entry
	position := map[int]int{}
	var stack []node
	for _, o := range a.list(a.s, raw(form, "Fields")) {
		stack = append(stack, node{o: o, parent: -1})
	}
	seen := map[onepdf.Ref]bool{}
	// strays are fields that name a parent other than the one they are listed
	// under; they inherit from it all the same.
	var strays []*onepdf.Dict
	for len(stack) > 0 && a.step() {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		ref, indirect := it.o.(onepdf.Ref)
		var twice bool
		if indirect {
			// A field listed again is taken once more, for what it inherits
			// there: it and what is below it may not change.
			if twice = seen[ref]; twice && a.fields[ref.Number].twice {
				// Listed a third time: this parent is not asked about it
				// again, so it may not be filled either.
				if it.parent >= 0 {
					tree[it.parent].state.blocked = true
				}
				continue
			}
			seen[ref] = true
		}
		d := dictOf(resolve(a.s, it.o))
		if d == nil {
			continue
		}
		state := it.state
		state.twice = state.twice || twice
		// A viewer that follows /Parent knows a child that has none by its own
		// name.
		var parentName string
		// A field inherits from the parent it names (12.7.4.1). Where that is not the field it is listed under, what
		// it holds is not known here, and it may not be filled.
		if d.Has("Parent") {
			p, ok := d.Raw("Parent").(onepdf.Ref)
			if it.parent < 0 {
				state.name = a.readAbove(d).name
				parentName = state.name
			} else if ok && p.Number == tree[it.parent].number {
				parentName = state.parentName
			} else {
				parentName = a.readAbove(d).name
			}
			if it.parent < 0 || !ok || p.Number != tree[it.parent].number {
				state.blocked = true
				strays = append(strays, d)
			}
		}
		partial := a.partialName(d)
		if !a.charge(len(partial)/64 + len(state.name)/64 + len(parentName)/64) {
			return
		}
		state.name, state.parentName = a.joinName(state.name, partial), a.joinName(parentName, partial)
		// Without a name or a /Parent it is only a widget of the field it is
		// listed under.
		if partial == "" && !d.Has("Parent") {
			state.parentName = state.name
		}
		if ft := nameOf(d, "FT"); ft != "" {
			state.kind, state.signature = ft, ft == "Sig"
		}
		if d.Has("Ff") {
			state.flags = d.IntOr("Ff", 0)
		}
		if d.Has("V") {
			state.signed = true
			state.held = !emptyText(resolve(a.s, d.Raw("V")))
		}
		kids := a.list(a.s, d.Raw("Kids"))
		if len(kids) == 0 && !state.signature {
			a.typed = true
		}
		for _, name := range []string{state.name, state.parentName} {
			if name != "" {
				a.names[name] = a.names[name] || state.signature && state.signed
			}
		}
		if indirect {
			a.assign(ref.Number, roleField)
			// A value of its own, kept, is what a field shows, whatever
			// has become of the one above it. An empty one shows nothing.
			if now := dictOf(object(a.n, ref.Number)); now != nil {
				if !a.equal(d.Raw("V"), now.Raw("V")) {
					state.filled = true
				} else if d.Has("V") && !emptyText(resolve(a.s, d.Raw("V"))) {
					state.filled = false
				}
			}
			a.fields[ref.Number] = state
		}
		// What shows a signature that has been made may not change at all.
		if !(state.signature && state.signed) {
			redraw := refusedChange
			if a.mayFill(state) && state.filled {
				redraw = uncheckedChange
				if !state.held && state.kind != "Btn" {
					redraw = permittedChange
				}
			}
			x.appearance(d.Raw("AP"), redraw)
		}
		for _, k := range kids {
			stack = append(stack, node{k, state, len(tree)})
		}
		if indirect {
			position[ref.Number] = len(tree)
		}
		tree = append(tree, entry{state, ref.Number, it.parent})
	}
	// A widget is below the parent it names, listed among its kids or not, and
	// so on up: the chain is followed to the first field of the tree. walked keeps each step from being taken twice, circles included.
	walked := map[onepdf.Ref]bool{}
	// unlisted holds the widgets of pages that the form does not list.
	var unlisted []fieldState
	taken := map[onepdf.Ref]bool{}
	for _, o := range annots {
		if !a.step() {
			return
		}
		if ref, ok := o.(onepdf.Ref); ok {
			if _, listed := a.fields[ref.Number]; listed || taken[ref] {
				continue
			}
			taken[ref] = true
		}
		d := dictOf(resolve(a.s, o))
		if d == nil {
			continue
		}
		strays = append(strays, d)
		if nameOf(d, "Subtype") != "Widget" {
			continue
		}
		var up inherited
		if d.Has("Parent") {
			up = a.readAbove(d)
		}
		partial := a.partialName(d)
		if !a.charge(len(partial)/64 + len(up.name)/64) {
			return
		}
		w := a.inherit(d, up)
		name := a.joinName(up.name, partial)
		if name != "" {
			a.names[name] = a.names[name]
		}
		unlisted = append(unlisted, fieldState{name: name, parentName: name, kind: w.kind, flags: w.flags, held: w.held})
	}
	for _, d := range strays {
		for next := d.Raw("Parent"); next != nil && a.step(); {
			if p, ok := next.(onepdf.Ref); ok {
				if i, ok := position[p.Number]; ok {
					tree[i].state.blocked = true
					break
				}
				if walked[p] {
					break
				}
				walked[p] = true
				next = resolve(a.s, p)
				continue
			}
			up := dictOf(next)
			if up == nil {
				break
			}
			next = up.Raw("Parent")
		}
	}
	// A value set on a field counts for every field and widget below it: viewers
	// show it there, over a value of their own too. So the field is filled in
	// only if all of them may be, and a value set there takes the place of any
	// they show.
	up := func() {
		for i := len(tree) - 1; i >= 0 && a.step(); i-- {
			e := &tree[i]
			if e.number != 0 {
				e.state.twice = a.fields[e.number].twice
			}
			if e.parent < 0 {
				continue
			}
			above := &tree[e.parent].state
			// A button among text fields, or the reverse, is not one field.
			if !a.mayFill(e.state) || (e.state.kind == "Btn") != (above.kind == "Btn") {
				above.blocked = true
			}
			above.over = above.over || e.state.held || e.state.over
		}
	}
	up()
	// Fields of one full name are one field (12.7.4.2), and viewers show the
	// value of one in the widgets of the others, whether or not the form says
	// they are related. So what holds of one holds of all. A field that has two
	// names belongs to both.
	type group struct {
		count         int
		blocked, over bool
		// buttons and others say which types the fields have.
		buttons, others bool
	}
	groups := map[string]*group{}
	of := func(name string) *group {
		if name == "" || !a.charge(1+len(name)/64) {
			return &group{}
		}
		g := groups[name]
		if g == nil {
			g = &group{}
			groups[name] = g
		}
		return g
	}
	join := func(name string, f fieldState, first bool) {
		g := of(name)
		if first {
			g.count++
		}
		g.blocked = g.blocked || !a.mayFill(f)
		g.over = g.over || f.held || f.over
		g.buttons = g.buttons || f.kind == "Btn"
		g.others = g.others || f.kind == "Tx" || f.kind == "Ch"
	}
	for _, f := range unlisted {
		join(f.name, f, true)
	}
	// What a group adds to one field reaches the fields above it, which may
	// have names of their own, so this is repeated until nothing changes.
	for round := 0; !a.unsure; round++ {
		for i := range tree {
			if !a.step() {
				return
			}
			f := tree[i].state
			join(f.name, f, round == 0)
			if f.parentName != f.name {
				join(f.parentName, f, round == 0)
			}
		}
		changed := false
		for i := range tree {
			if !a.step() {
				return
			}
			f := &tree[i].state
			for _, name := range []string{f.name, f.parentName} {
				g := of(name)
				if g.count < 2 {
					continue
				}
				if g.blocked && !f.blocked {
					f.blocked, changed = true, true
				}
				// A value of one type is none for a field of another.
				if (g.over || g.buttons && g.others) && !f.over {
					f.over, changed = true, true
				}
			}
		}
		if !changed {
			break
		}
		// Names that lead into one another this far are not sorted out.
		a.unsure = round == 4
		up()
	}
	for _, e := range tree {
		if f, ok := a.fields[e.number]; ok {
			f.blocked = f.blocked || e.state.blocked
			f.over = f.over || e.state.over
			a.fields[e.number] = f
		}
	}
	if a.unsure {
		for n, f := range a.fields {
			f.blocked = true
			a.fields[n] = f
		}
	}
}

// joinName puts a partial name after a full name. The periods of a partial name
// separate names as well, and empty parts are passed over, so that names are
// equal where viewers may take them for one. A name too long to be compared
// sets unsure.
func (a *analysis) joinName(name, partial string) string {
	for partial != "" {
		var part string
		if part, partial, _ = strings.Cut(partial, "."); part == "" {
			continue
		}
		if name != "" {
			part = "." + part
		}
		if len(name)+len(part) > maxName {
			a.unsure = true
			return name
		}
		name += part
	}
	return name
}

// partialName returns the text of the /T of a field, "" when it has none. One
// that viewers may not all read alike, being no string or holding what is not
// plain text, sets unsure.
func (a *analysis) partialName(d *onepdf.Dict) string {
	v := d.Get("T")
	if v == nil {
		return ""
	}
	s, ok := v.(onepdf.String)
	if !ok || !a.charge(len(s)/64) {
		a.unsure = true
		return ""
	}
	text := s.Text()
	if strings.ContainsFunc(text, func(r rune) bool { return unicode.IsControl(r) || r == '\uFFFD' || r == '\uFEFF' }) {
		a.unsure = true
	}
	return text
}

// inherited is what the fields above a dictionary give it.
type inherited struct {
	name  string
	kind  onepdf.Name
	flags int64
	held  bool
	// depth is the number of fields read.
	depth int
}

// inherit adds to what is inherited from above what d says itself. The type is
// the nearest one; a flag or a value anywhere counts.
func (a *analysis) inherit(d *onepdf.Dict, up inherited) inherited {
	if ft := nameOf(d, "FT"); ft != "" {
		up.kind = ft
	}
	if d.Has("Ff") {
		up.flags |= d.IntOr("Ff", 0)
	}
	if d.Has("V") {
		up.held = up.held || !emptyText(resolve(a.s, d.Raw("V")))
	}
	return up
}

// readAbove reads the fields that d is below, following /Parent (ISO 32000-2
// 12.7.4.1 and 12.7.4.2).
func (a *analysis) readAbove(d *onepdf.Dict) inherited {
	type link struct {
		ref onepdf.Ref // zero for a direct dictionary
		d   *onepdf.Dict
	}
	var (
		chain []link
		out   inherited
		ref   onepdf.Ref
	)
	seen := map[onepdf.Ref]int{} // the position of each in chain
	// Where the parents run in a circle, what a field on it gives depends on
	// where the circle was entered: only what leads to the entry is kept.
	keep := -1
	circle := false
	for next := d.Raw("Parent"); next != nil && a.step(); {
		if p, ok := next.(onepdf.Ref); ok {
			if known, ok := a.above[p]; ok {
				out = known
				break
			}
			if i, ok := seen[p]; ok {
				keep, circle = i, true
				break
			}
			seen[p] = len(chain)
			ref, next = p, resolve(a.s, p)
			continue
		}
		up := dictOf(next)
		if up == nil {
			break
		}
		// So long a chain is not put together.
		if len(chain) == maxName {
			a.unsure = true
			break
		}
		chain = append(chain, link{ref, up})
		ref, next = onepdf.Ref{}, up.Raw("Parent")
	}
	if out.depth+len(chain) > maxName {
		a.unsure = true
	}
	for i := len(chain) - 1; i >= 0; i-- {
		l := chain[i]
		partial := a.partialName(l.d)
		if !a.charge(1 + len(partial)/64 + len(out.name)/64) {
			break
		}
		out = a.inherit(l.d, out)
		out.name = a.joinName(out.name, partial)
		out.depth++
		if l.ref != (onepdf.Ref{}) && (!circle || i <= keep) {
			a.above[l.ref] = out
		}
	}
	return out
}

const (
	flagReadOnly   = 1 << 0  // ISO 32000-2 Table 227
	flagPushButton = 1 << 16 // ISO 32000-2 Table 229
)

// emptyText reports whether a field with this value is empty: it has none, an
// empty string, or a byte order mark alone (ISO 32000-2 7.9.2.2). A name, an
// array or a number is a value.
func emptyText(v onepdf.Object) bool {
	if s, ok := v.(onepdf.String); ok {
		switch string(s) {
		case "", "\xfe\xff", "\xef\xbb\xbf":
			return true
		}
		return false
	}
	return v == nil
}

// mayFill reports whether the document permits giving the field a value after
// signing: a text or choice field, a check box or a radio button (ISO 32000-2
// 12.7.5). The caller asks what it held, and whether filling in is wanted.
func (a *analysis) mayFill(f fieldState) bool {
	button := f.kind == "Btn" && f.flags&flagPushButton == 0
	return a.level >= 2 && (f.kind == "Tx" || f.kind == "Ch" || button) &&
		f.flags&flagReadOnly == 0 && !f.twice && !f.blocked && !a.locked(f)
}

// exclusive hands out the roles that need an object to belong to one structure
// alone. It counts the references the structure makes to each object, and a
// role is given only where they are all the references there are.
type exclusive struct {
	a      *analysis
	inside map[int]int
	wanted map[int]role
	seen   map[int]bool
}

// follow counts the reference o, if it is one, and returns what it names the
// first time it is followed, and o itself when it is direct.
func (x *exclusive) follow(o onepdf.Object, r role) onepdf.Object {
	if !x.a.step() {
		return nil
	}
	ref, ok := o.(onepdf.Ref)
	if !ok {
		return o
	}
	x.inside[ref.Number]++
	if _, ok := x.wanted[ref.Number]; !ok {
		x.wanted[ref.Number] = r
	}
	if x.seen[ref.Number] {
		return nil
	}
	x.seen[ref.Number] = true
	return resolve(x.a.s, ref)
}

// appearance walks an AP dictionary (ISO 32000-2 12.5.5): the streams of N, R
// and D, and the dictionaries of states that lead to them. What a stream draws
// with is not part of it.
func (x *exclusive) appearance(ap onepdf.Object, redraw verdict) {
	// refuse records the strictest verdict of the fields that draw an object.
	refuse := func(o onepdf.Object) (again bool) {
		ref, ok := o.(onepdf.Ref)
		if !ok {
			return false
		}
		if was, ok := x.a.fillable[ref.Number]; !ok {
			x.a.fillable[ref.Number] = redraw
		} else if redraw < was {
			x.a.fillable[ref.Number] = redraw
			return true
		}
		return false
	}
	// visit goes into o and returns it when it is a dictionary with more
	// below. An object gone into before is gone into again, at most twice,
	// when it turns out that what is under it is held to a stricter verdict; its references were
	// counted the first time.
	visit := func(o onepdf.Object, count bool) (*onepdf.Dict, bool) {
		if !x.a.step() {
			return nil, false
		}
		again := refuse(o)
		var v onepdf.Object
		if count {
			v = x.follow(o, roleAppearance)
		}
		if _, ref := o.(onepdf.Ref); v == nil && (again || !count && !ref) {
			v, count = resolve(x.a.s, o), false
		}
		if d, ok := v.(*onepdf.Dict); ok {
			return d, count
		}
		return nil, false
	}
	top, count := visit(ap, true)
	for _, key := range []string{"N", "R", "D"} {
		if states, count := visit(raw(top, key), count); states != nil && x.a.charge(states.Len()) {
			for _, o := range states.All() {
				visit(o, count)
			}
		}
	}
}

// The keys of the document security store and of its validation-related
// information (EN 319 142-1 section 5.4).
var (
	dssKeys = []string{"Type", "Certs", "CRLs", "OCSPs", "VRI"}
	vriKeys = []string{"Type", "Cert", "CRL", "OCSP", "TU", "TS"}
)

func (x *exclusive) store(catalog *onepdf.Dict) {
	data := func(o onepdf.Object) {
		for _, v := range x.a.list(x.a.s, x.follow(o, roleStoreArray)) {
			x.follow(v, roleStoreData)
		}
	}
	// follow returns nil for an array gone into before, so that list is not
	// asked for it again.
	dss := dictOf(x.follow(raw(catalog, "DSS"), roleDSS))
	for _, key := range []string{"Certs", "CRLs", "OCSPs"} {
		data(raw(dss, key))
	}
	vri := dictOf(x.follow(raw(dss, "VRI"), roleVRI))
	if vri == nil || !x.a.charge(vri.Len()) {
		return
	}
	for _, o := range vri.All() {
		entry := dictOf(x.follow(o, roleVRIEntry))
		for _, key := range []string{"Cert", "CRL", "OCSP"} {
			data(raw(entry, key))
		}
		x.follow(raw(entry, "TU"), roleStoreData)
		x.follow(raw(entry, "TS"), roleStoreData)
	}
}

// assign gives the roles to the objects that everything reachable from the
// trailer refers to only through their structure.
func (x *exclusive) assign(trailer *onepdf.Dict) {
	a := x.a
	total := map[int]int{}
	stack := []onepdf.Object{trailer}
	for len(stack) > 0 && a.step() {
		o := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if ref, ok := o.(onepdf.Ref); ok {
			if total[ref.Number]++; total[ref.Number] > 1 {
				continue
			}
			o = object(a.s, ref.Number)
		}
		a.children(o, func(v onepdf.Object) { stack = append(stack, v) })
	}
	for n, r := range x.wanted {
		if total[n] == x.inside[n] {
			a.assign(n, r)
		}
	}
}

// certification returns the level a DocMDP transform of the signature
// dictionary sets, or 0.
func (b *budget) certification(d *onepdf.Document, sig *onepdf.Dict) int {
	level := 0
	for _, t := range b.transforms(d, sig, "DocMDP") {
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

// transforms returns the parameters of the transforms of one method among the
// first 64 signature references.
func (b *budget) transforms(d *onepdf.Document, sig *onepdf.Dict, method onepdf.Name) []*onepdf.Dict {
	if sig == nil {
		return nil
	}
	refs, ok := resolve(d, sig.Raw("Reference")).(*onepdf.Array)
	if !ok {
		return nil
	}
	var out []*onepdf.Dict
	for i := range min(refs.Len(), 64) {
		if !b.charge(1) {
			break
		}
		ref := dictOf(resolve(d, refs.Raw(i)))
		if ref != nil && nameOf(ref, "TransformMethod") == method {
			if p := ref.Dict("TransformParams"); p != nil {
				out = append(out, p)
			} else {
				out = append(out, onepdf.NewDict())
			}
		}
	}
	return out
}

// permissions reads what the signatures of the signed revision permit. form is
// its form.
func (a *analysis) permissions(form *onepdf.AcroForm) {
	a.level = 0
	lower := func(p int) {
		if p > 0 && (a.level == 0 || p < a.level) {
			a.level = p
		}
	}
	lower(a.certification(a.s, a.s.Catalog().Dict("Perms").Dict("DocMDP")))
	// Names that several locks share are read once.
	read := map[onepdf.Ref]map[string]bool{}
	lock := func(l *onepdf.Dict) {
		if !a.step() {
			return
		}
		ref, shared := l.Raw("Fields").(onepdf.Ref)
		names := read[ref]
		if !shared || names == nil {
			names = map[string]bool{}
			for _, x := range a.list(a.s, l.Raw("Fields")) {
				if s, ok := x.(onepdf.String); ok && a.charge(len(s)/64) {
					names[a.joinName("", s.Text())] = true
				}
			}
			if shared {
				read[ref] = names
			}
		}
		a.locks = append(a.locks, fieldLock{nameOf(l, "Action"), names})
	}
	if form != nil {
		seen := 0
		for f := range form.All() {
			if !a.step() {
				break
			}
			if f.Kind() != onepdf.FieldSignature {
				continue
			}
			v, ok := f.RawValue().(*onepdf.Dict)
			if !ok || seen == 4096 {
				continue
			}
			seen++
			lower(a.certification(a.s, v))
			if l := f.Dict().Dict("Lock"); l != nil {
				lock(l)
				if p := int(l.IntOr("P", 0)); p >= 1 && p <= 3 {
					lower(p)
				}
			}
			for _, t := range a.transforms(a.s, v, "FieldMDP") {
				lock(t)
			}
		}
	}
	if a.level == 0 {
		a.level, a.uncertified = 2, true
	}
}

// locked reports whether a field lock (ISO 32000-2 12.7.5.5) covers the field.
func (a *analysis) locked(f fieldState) bool {
	for _, l := range a.locks {
		if !a.step() {
			return true
		}
		for _, name := range []string{f.name, f.parentName} {
			// A lock on a field covers its children.
			listed := l.names[name]
			for i := 0; !listed && i < len(name); i++ {
				if name[i] == '.' {
					listed = !a.charge(1+i/64) || l.names[name[:i]]
				}
			}
			switch l.action {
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
	}
	return false
}

// analyse is the whole judgement of what was done to a signed revision, and
// all that the rest of the package knows of it. s is that revision and n the
// file, whose bytes are given too; form is the form of s. It returns the
// changes and the first that is not allowed. A change that depends on a later
// signature verifying is returned as allowed, for the caller to settle. The
// error is the budget's.
func analyse(b *budget, opts ChangeOptions, file []byte, s, n *onepdf.Document, form *onepdf.AcroForm) ([]Change, *Change, error) {
	a := &analysis{
		budget: b, opts: opts, s: s, n: n,
		roles: map[int]role{}, fields: map[int]fieldState{}, fillable: map[int]verdict{},
		inS: map[int]bool{}, referenced: map[int]bool{}, reached: map[int]bool{}, added: map[int]bool{},
		names: map[string]bool{}, above: map[onepdf.Ref]inherited{},
	}
	// A damaged file, which can be read in more than one way, is refused
	// rather than compared.
	revisions := n.Revisions()
	if slices.ContainsFunc(revisions, func(v onepdf.Revision) bool { return v.XRefOffset() < 0 }) {
		a.refuse(0, ChangeOther, "the file is damaged, so later changes cannot be ruled out")
		return a.changes, a.refused, b.err
	}
	if last := revisions[len(revisions)-1].EndOffset(); last >= 0 && last < int64(len(file)) && !blank(file[last:]) {
		a.refuse(0, ChangeOther, "data follows the last revision")
	}
	a.run(form)
	for _, d := range []*onepdf.Document{s, n} {
		if slices.ContainsFunc(d.Diagnostics(), func(x onepdf.Diagnostic) bool { return x.Severity != onepdf.DiagInfo }) {
			a.refuse(0, ChangeOther, "the file is damaged, so later changes cannot be ruled out")
			break
		}
	}
	return a.changes, a.refused, b.err
}

func (a *analysis) numbers(d *onepdf.Document) []int {
	var out []int
	for n := range lastRevision(d).Objects() {
		if !a.step() {
			break
		}
		out = append(out, n)
		if len(out) > maxObjects {
			break
		}
	}
	return out
}

func (a *analysis) run(form *onepdf.AcroForm) {
	before, after := a.numbers(a.s), a.numbers(a.n)
	if len(before) > maxObjects || len(after) > maxObjects {
		a.refuse(0, ChangeOther, "the file has too many objects to compare")
		return
	}
	sTrailer, nTrailer := lastRevision(a.s).Trailer(), lastRevision(a.n).Trailer()
	if raw(sTrailer, "Root") != raw(nTrailer, "Root") {
		a.refuse(0, ChangeOther, "the document catalog was replaced")
	}
	if !a.equal(raw(sTrailer, "Encrypt"), raw(nTrailer, "Encrypt")) {
		a.refuse(0, ChangeOther, "the encryption of the file changed")
	}
	a.before = before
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
			a.charge(length(o) / parseBytes)
			if v, ok := o.(*onepdf.Array); ok && !a.charge(elementCost*v.Len()) {
				return
			}
			a.children(o, func(x onepdf.Object) { stack = append(stack, x) })
		}
	}
	for _, n := range before {
		// Every object of the signed revision is parsed here.
		if !a.charge(parseCost) {
			return
		}
		note(object(a.s, n))
	}
	note(raw(sTrailer, "Root"))
	note(raw(sTrailer, "Info"))

	a.permissions(form)
	a.classify()

	present := map[int]bool{}
	for _, n := range after {
		present[n] = true
		// A reference that led nowhere when it was signed must still do so.
		if !a.inS[n] && a.referenced[n] {
			a.refuse(n, ChangeContent, "an object the signed revision refers to was supplied afterwards")
		}
	}
	for _, n := range before {
		if !a.step() {
			return
		}
		if !present[n] {
			a.deleted(n)
			continue
		}
		if a.same(n) {
			continue
		}
		// References name a generation: under another one they lead nowhere.
		if x, ok := a.s.XRef(n); ok && a.referenced[n] {
			if y, ok := a.n.XRef(n); ok && x.Generation != y.Generation {
				a.show(n, ChangeContent, false, "an object was given another generation number")
				continue
			}
		}
		a.changed(n)
	}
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
	case r.store():
		a.add(n, ChangeValidationData, true, "validation data removed")
	case r == roleAnnotation:
		a.annotationChange(n, "deleted", dictOf(object(a.s, n)), nil)
	case r == roleNone && !a.referenced[n] && a.structural(n):
	default:
		a.refuse(n, ChangeOther, "an object of the signed revision was deleted")
	}
}

// annotationChange records that an annotation other than a signature widget
// was added, changed or deleted; was and is are its dictionary in the signed
// revision and in the file, nil where there is none. It passes a certification
// of level 3 when it shows nothing before and after. An added note or markup
// is a change that cannot be checked. An annotation that was there may change
// only its dates and name in the file as it ends up, and may not be deleted; an added link that shows
// nothing may only lead somewhere. No option changes that.
func (a *analysis) annotationChange(n int, what string, was, is *onepdf.Dict) {
	v := refusedChange
	shown := !((was == nil || showsNothing(a.s, was)) && (is == nil || showsNothing(a.n, is)))
	switch {
	case what != "added" && !a.onlyDates(was, is), what == "added" && !shown && !a.plainLink(is):
	case a.level == 3 && !shown:
		v = permittedChange
	case what == "added" && a.note(is):
		v = uncheckedChange
	}
	// A link is named as one: whoever reads the list has to see that the page
	// now leads somewhere.
	description := "an annotation "
	if nameOf(was, "Subtype") == "Link" || nameOf(is, "Subtype") == "Link" {
		description = "a link "
	}
	accepted := v == permittedChange || v == uncheckedChange && a.opts.AllowUncheckedVisibleContent
	if a.level == 3 && a.opts.AllowAnnotations && !accepted && shown {
		description += "that shows something "
	}
	if what != "changed" {
		description += "was "
	}
	a.judge(n, ChangeAnnotation, v, a.opts.AllowAnnotations, description+what)
}

// onlyDates reports whether an annotation differs in nothing but its dates and
// name (ISO 32000-2 Table 166 and Table 172).
func (a *analysis) onlyDates(was, is *onepdf.Dict) bool {
	if was == nil || is == nil {
		return false
	}
	for _, k := range a.keys(was, is) {
		if k != "M" && k != "NM" && k != "CreationDate" {
			return false
		}
	}
	return true
}

// plainLink reports whether following a link does no more than lead somewhere:
// it has a destination, or one URI or GoTo action (ISO 32000-2 12.6), with
// nothing chained to it and no address but a web or mail address.
func (a *analysis) plainLink(d *onepdf.Dict) bool {
	if d == nil || d.Has("AA") || d.Has("PA") {
		return false
	}
	if !d.Has("A") {
		return true
	}
	action := d.Dict("A")
	if action == nil || action.Has("Next") {
		return false
	}
	switch nameOf(action, "S") {
	case "GoTo":
		return true
	case "URI":
		uri, ok := action.Text("URI")
		return ok && a.charge(len(uri)/64) && webAddress(string(uri))
	}
	return false
}

// webAddress reports whether uri, the bytes of the string as they are, is a web
// or mail address. ISO 32000-2 12.6.4.8 has a URI in 7-bit ASCII. Anything
// else is refused, spaces and control characters included, so that no reading
// of the string, as PDF text or as a browser takes it, finds another scheme.
func webAddress(uri string) bool {
	for i := 0; i < len(uri); i++ {
		if uri[i] <= ' ' || uri[i] > '~' {
			return false
		}
	}
	scheme, _, found := strings.Cut(uri, ":")
	return found && (strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https") || strings.EqualFold(scheme, "mailto"))
}

// The markup annotations that are notes and marks on a page (ISO 32000-2
// Table 171), and those of them that mark up text. File attachments, sounds,
// projections and redactions are left out: they are not only marks.
var (
	textMarkup = []onepdf.Name{"Highlight", "Underline", "StrikeOut", "Squiggly", "Caret"}
	otherNotes = []onepdf.Name{"Text", "FreeText", "Line", "Square", "Circle", "Polygon", "PolyLine", "Stamp", "Ink"}
)

// note reports whether an added annotation is a note or markup, or the pop-up
// of one that was added too, that the document permits: any after a
// certification of level 3, and text markup where no level is stated. One with
// actions is neither.
func (a *analysis) note(d *onepdf.Dict) bool {
	if d == nil || d.Has("A") || d.Has("AA") || d.Has("PA") || a.level != 3 && !a.uncertified {
		return false
	}
	subtype := nameOf(d, "Subtype")
	if subtype == "Popup" {
		parent, ok := d.Raw("Parent").(onepdf.Ref)
		if !ok || a.inS[parent.Number] {
			return false
		}
		subtype = nameOf(dictOf(resolve(a.n, parent)), "Subtype")
	}
	return slices.Contains(textMarkup, subtype) || a.level == 3 && slices.Contains(otherNotes, subtype)
}

// showsNothing reports whether an annotation is one that draws nothing: a link
// without an appearance whose border has no width (ISO 32000-2 12.5.4 and
// 12.5.6.5). Every other kind may be drawn by a viewer in its own way,
// whatever its rectangle (12.5.3, NoZoom).
func showsNothing(d *onepdf.Document, annotation *onepdf.Dict) bool {
	if nameOf(annotation, "Subtype") != "Link" || resolve(d, annotation.Raw("AP")) != nil {
		return false
	}
	zero := func(o onepdf.Object) bool {
		v := resolve(d, o)
		return v == onepdf.Int(0) || v == onepdf.Real(0)
	}
	if bs := resolve(d, annotation.Raw("BS")); bs != nil {
		style, ok := bs.(*onepdf.Dict)
		return ok && zero(style.Raw("W"))
	}
	border, ok := resolve(d, annotation.Raw("Border")).(*onepdf.Array)
	return ok && border.Len() >= 3 && zero(border.Raw(2))
}

// sameType reports whether two objects are of one of the types that a role
// with rules of its own may have.
func sameType(x, y onepdf.Object) bool {
	switch x.(type) {
	case *onepdf.Dict:
		_, ok := y.(*onepdf.Dict)
		return ok
	case *onepdf.Array:
		_, ok := y.(*onepdf.Array)
		return ok
	case *onepdf.Stream:
		_, ok := y.(*onepdf.Stream)
		return ok
	}
	return false
}

// shaped reports whether o is what an object of this part of the security
// store, of the metadata or of the document information can be.
func (a *analysis) shaped(r role, o onepdf.Object) bool {
	dict := func(keys []string, value func(onepdf.Object) bool) bool {
		d, ok := o.(*onepdf.Dict)
		if !ok || !a.charge(d.Len()) {
			return false
		}
		for k, v := range d.All() {
			if keys != nil && !slices.Contains(keys, k) || value != nil && !value(v) {
				return false
			}
		}
		return true
	}
	isRef := func(v onepdf.Object) bool { _, ok := v.(onepdf.Ref); return ok }
	switch r {
	case roleDSS:
		return dict(dssKeys, nil)
	case roleStoreArray:
		v, ok := o.(*onepdf.Array)
		if !ok || !a.charge(v.Len()) {
			return false
		}
		for _, x := range v.All() {
			if !isRef(x) {
				return false
			}
		}
		return true
	case roleVRI:
		return dict(nil, func(v onepdf.Object) bool { _, ok := v.(*onepdf.Dict); return ok || isRef(v) })
	case roleVRIEntry:
		return dict(vriKeys, nil)
	case roleStoreData:
		switch o.(type) {
		case *onepdf.Stream, onepdf.String:
			return true
		}
	case roleMetadata:
		_, ok := o.(*onepdf.Stream)
		return ok
	case roleInfo:
		return dict(nil, func(v onepdf.Object) bool {
			switch v.(type) {
			case *onepdf.Array, *onepdf.Dict, *onepdf.Stream:
				return false
			}
			return true
		})
	}
	return false
}

// changed judges an object that was in the signed revision and differs.
func (a *analysis) changed(n int) {
	was, is := object(a.s, n), object(a.n, n)
	before, after := dictOf(was), dictOf(is)
	r := a.roles[n]
	switch r {
	case roleCatalog, roleForm, roleFieldList, rolePage, roleAnnotList, roleField:
		if !sameType(was, is) {
			a.show(n, ChangeOther, false, "an object was replaced by one of another type")
			return
		}
	}
	switch {
	case r == roleContent:
		a.show(n, ChangeContent, false, "page content or resources changed")
	case r == roleCatalog:
		a.catalogRule(n, before, after)
	case r == roleForm:
		a.formRule(n, before, after)
	case r == roleFieldList:
		a.fieldsRule(n, a.list(a.s, was), a.list(a.n, is))
	case r == rolePage:
		a.pageRule(n, before, after)
	case r == roleAnnotList:
		a.annotsRule(n, a.list(a.s, was), a.list(a.n, is))
	case r == roleField:
		a.fieldRule(n, before, after)
	case r == roleAppearance:
		a.judge(n, ChangeForm, a.fillable[n], a.opts.AllowFormFilling, "the appearance of a form field changed")
	case r == roleAnnotation:
		a.annotationChange(n, "changed", before, after)
	case r.store():
		a.add(n, ChangeValidationData, a.shaped(r, is), "validation data changed")
	case r == roleMetadata:
		a.add(n, ChangeOther, a.shaped(r, is), "the document metadata changed")
	case r == roleInfo:
		a.add(n, ChangeOther, a.shaped(r, is), "the document information changed")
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
	if !a.charge(before.Len() + after.Len()) {
		return nil
	}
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
			a.add(n, ChangeValidationData, a.shaped(roleDSS, resolve(a.n, after.Raw(k))), "a document security store was added or changed")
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
			a.show(n, ChangeOther, false, "the catalog entry /"+k+" changed")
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
			if !a.isList(after, k) {
				a.refuse(n, ChangeForm, "the form's list of fields is not a list")
				continue
			}
			a.fieldsRule(n, a.list(a.s, before.Raw(k)), a.list(a.n, after.Raw(k)))
		case "SigFlags":
			x, y := before.IntOr(k, 0), after.IntOr(k, 0)
			a.add(n, ChangeSignature, x&y == x, "the form's signature flags changed")
		case "DR":
			a.add(n, ChangeForm, a.defaultResources(before.Raw(k), after.Raw(k)), "the form's default resources changed")
		default:
			a.show(n, ChangeForm, false, "the form entry /"+k+" changed")
		}
	}
}

// isList reports whether the entry of d, a dictionary of the file, is absent or
// an array.
func (a *analysis) isList(d *onepdf.Dict, key string) bool {
	_, ok := resolve(a.n, d.Raw(key)).(*onepdf.Array)
	return ok || !d.Has(key)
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
		if !a.step() {
			return
		}
		a.newWidget(n, x, true)
	}
}

func (a *analysis) annotsRule(n int, before, after []onepdf.Object) {
	more, ok := a.appended(before, after)
	if !ok {
		a.show(n, ChangeAnnotation, false, "an annotation was removed, replaced or reordered")
		return
	}
	for _, x := range more {
		if !a.step() {
			return
		}
		a.newWidget(n, x, false)
	}
}

func (a *analysis) pageRule(n int, before, after *onepdf.Dict) {
	if before == nil || after == nil {
		a.show(n, ChangeContent, false, "a page was replaced")
		return
	}
	for _, k := range a.keys(before, after) {
		switch k {
		case "Annots":
			// A page is not left naming an object that a later revision could
			// turn into its list.
			if !a.isList(after, k) {
				a.show(n, ChangeAnnotation, false, "the page's annotations are not a list")
				continue
			}
			a.annotsRule(n, a.list(a.s, before.Raw(k)), a.list(a.n, after.Raw(k)))
		default:
			a.show(n, ChangeContent, false, "the page entry /"+k+" changed")
		}
	}
}

// invisible reports whether a widget with this dictionary has a rectangle of
// no width and no height, in which nothing can be shown.
func invisible(d *onepdf.Document, widget *onepdf.Dict) bool {
	r, ok := resolve(d, widget.Raw("Rect")).(*onepdf.Array)
	if !ok || r.Len() != 4 {
		return false
	}
	var v [4]float64
	for i := range v {
		switch n := resolve(d, r.Raw(i)).(type) {
		case onepdf.Int:
			v[i] = float64(n)
		case onepdf.Real:
			v[i] = float64(n)
		default:
			return false
		}
	}
	return v[0] == v[2] && v[1] == v[3]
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

// newSignature judges a signature put into a signature field; was is the
// widget in the signed revision, nil when it is new. One that shows something,
// or takes away what the widget showed, is accepted only if it verifies with a
// signer the caller trusts.
func (a *analysis) newSignature(object int, was, widget *onepdf.Dict, value onepdf.Object) {
	number, stamp, ok := a.signatureValue(value)
	c := Change{Object: object, Kind: ChangeSignature, Description: "a signature was added"}
	if ok {
		c.Visible = !invisible(a.n, widget) || was != nil && !invisible(a.s, was)
	}
	switch {
	case !ok:
		c.Description = "a signature field was given something that is not a new signature"
	case stamp && c.Visible:
		c.Description = "a visible document time-stamp was added"
	case stamp:
		c.Allowed = true
	case a.level < 2:
		c.Description = "a signature was added to a document certified against changes"
	case c.Visible:
		c.Description = "a visible signature was added"
		c.Allowed, c.needs, c.field = true, number, object
	default:
		c.Allowed = true
	}
	a.record(c)
}

// newWidget judges an entry appended to the fields of the form or to the
// annotations of a page. All that may be added without an option naming it is
// a signature field.
func (a *analysis) newWidget(parent int, x onepdf.Object, field bool) {
	ref, isRef := x.(onepdf.Ref)
	d := dictOf(resolve(a.n, x))
	if !isRef || a.inS[ref.Number] || d == nil {
		// An unsigned field or widget of the signed revision may be listed
		// where it was not yet.
		a.show(parent, ChangeAnnotation, false, "an existing or direct object was added to a list")
		return
	}
	widget := nameOf(d, "Subtype") == "Widget"
	signature := nameOf(d, "FT") == "Sig"
	// ISO 32000-2 12.7.4.2: fields of one full name are one field.
	if d.Has("T") && widget && !d.Has("Parent") {
		unsure := a.unsure
		a.unsure = false
		name := a.joinName("", a.partialName(d))
		unread := a.unsure
		a.unsure = unsure
		if signed, taken := a.names[name]; taken || unread {
			description := "a field with the name of another was added"
			if signed {
				description = "a field with the name of a signed one was added"
			}
			a.show(ref.Number, ChangeForm, false, description)
			return
		}
	}
	if !signature || !widget {
		if field || widget || signature {
			a.show(ref.Number, ChangeForm, false, "a form field other than a signature widget was added")
			return
		}
		a.annotationChange(ref.Number, "added", nil, d)
		return
	}
	if a.added[ref.Number] {
		return
	}
	a.added[ref.Number] = true
	switch {
	case d.Has("A") || d.Has("AA") || d.Has("Kids") || d.Has("Parent"):
		a.show(ref.Number, ChangeSignature, false, "a signature field with actions or relatives was added")
	case d.Has("V"):
		a.newSignature(ref.Number, nil, d, d.Raw("V"))
	default:
		a.add(ref.Number, ChangeSignature, a.level >= 2 && invisible(a.n, d), "an empty signature field was added")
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
		a.show(n, ChangeSignature, false, "a signed signature field changed")
		return
	}
	allowed := []string{"V", "AP", "AS", "M", "RV", "I"}
	if state.signature {
		allowed = []string{"V", "AP", "AS", "M", "F", "Rect", "Lock"}
	}
	keys := a.keys(before, after)
	for _, k := range keys {
		if !slices.Contains(allowed, k) {
			a.show(n, ChangeForm, false, "the field entry /"+k+" changed")
			return
		}
	}
	if a.locked(state) || state.twice {
		a.show(n, ChangeForm, false, "a locked field, or one listed twice, changed")
		return
	}
	if state.signature {
		if !after.Has("V") {
			a.show(n, ChangeSignature, false, "an unsigned signature field changed")
			return
		}
		a.newSignature(n, before, after, after.Raw("V"))
		return
	}
	// An appearance changes only with the value it shows.
	drawn := slices.ContainsFunc(keys, func(k string) bool { return k == "AP" || k == "AS" || k == "RV" || k == "I" })
	v, description := refusedChange, ""
	switch {
	case !a.mayFill(state) || after.Has("Subtype") && nameOf(after, "Subtype") != "Widget":
		description = "a form field that may not be filled in was changed"
	case drawn && !state.filled:
		description = "the appearance of a form field changed without its value"
	case state.kind == "Btn":
		description = "a check box or radio button was changed"
		if state.filled && a.takes(state, before, after) {
			v = uncheckedChange
		}
	case state.held || state.over:
		description = "a field that had a value was changed"
		if state.filled && a.takes(state, before, after) {
			v = uncheckedChange
		}
	case after.Has("V") && !a.equal(before.Raw("V"), after.Raw("V")) && !a.takes(state, before, after):
		description = "a form field was given a value of another type"
	default:
		v, description = permittedChange, "a form field was filled in"
	}
	if !a.opts.AllowFormFilling {
		description = "a form field was changed after signing"
	}
	a.judge(n, ChangeForm, v, a.opts.AllowFormFilling, description)
}

// takes reports whether the value and state that a button or a field has now
// are ones it can show (ISO 32000-2 12.7.5). A value taken
// away, or put over one that was inherited, is not.
func (a *analysis) takes(f fieldState, before, after *onepdf.Dict) bool {
	if after.Has("AS") && !a.equal(before.Raw("AS"), after.Raw("AS")) {
		if _, ok := after.Raw("AS").(onepdf.Name); !ok {
			return false
		}
	}
	if a.equal(before.Raw("V"), after.Raw("V")) {
		return true
	}
	if !after.Has("V") || !before.Has("V") && f.held {
		return false
	}
	switch v := resolve(a.n, after.Raw("V")).(type) {
	case onepdf.Name:
		return f.kind == "Btn"
	case onepdf.String:
		return f.kind == "Tx" || f.kind == "Ch"
	case *onepdf.Stream:
		return f.kind == "Tx"
	case *onepdf.Array:
		if f.kind != "Ch" || !a.charge(v.Len()) {
			return false
		}
		for _, x := range v.All() {
			if _, ok := x.(onepdf.String); !ok {
				return false
			}
		}
		return true
	}
	return false
}
