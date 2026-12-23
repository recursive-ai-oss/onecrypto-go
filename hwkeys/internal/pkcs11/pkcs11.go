// Package pkcs11 makes the calls of PKCS #11 (Cryptoki) v2.40 and v3.x through
// a module's function list, and reads and writes its structures. Section
// numbers are those of the PKCS #11 Specification v3.1.
//
// The module is foreign code. Every length and count it answers with is checked
// before it is used. What a module writes into memory it was given cannot be
// checked at all.
//
// Nothing here is safe for concurrent use: the caller serialises the calls into
// one module.
package pkcs11

import (
	"encoding/binary"
	"runtime"
	"strings"

	"recursiveai.org/go/onecrypto/hwkeys/internal/ffi"
	"recursiveai.org/go/onecrypto/hwkeys/internal/mem"
)

// Limits on what a module may answer with.
const (
	maxSlots      = 4096
	maxMechanisms = 1 << 16
	maxAttribute  = 1 << 20
	findBatch     = 64
)

// The function list holds these many functions in version 2.40, which is what
// C_GetFunctionList returns for every version (3.4).
const functions = 68

// Positions in CK_FUNCTION_LIST (pkcs11f.h order).
const (
	fInitialize        = 0
	fFinalize          = 1
	fGetInfo           = 2
	fGetSlotList       = 4
	fGetSlotInfo       = 5
	fGetTokenInfo      = 6
	fGetMechanismList  = 7
	fOpenSession       = 12
	fCloseSession      = 13
	fGetSessionInfo    = 15
	fLogin             = 18
	fLogout            = 19
	fCreateObject      = 20
	fDestroyObject     = 22
	fGetAttributeValue = 24
	fFindObjectsInit   = 26
	fFindObjects       = 27
	fFindObjectsFinal  = 28
	fDecryptInit       = 33
	fDecrypt           = 34
	fSignInit          = 42
	fSign              = 43
	fGenerateKeyPair   = 59
	fDeriveKey         = 62
)

var names = map[int]string{
	fInitialize: "C_Initialize", fFinalize: "C_Finalize", fGetInfo: "C_GetInfo", fGetSlotList: "C_GetSlotList",
	fGetSlotInfo: "C_GetSlotInfo", fGetTokenInfo: "C_GetTokenInfo", fGetMechanismList: "C_GetMechanismList",
	fOpenSession: "C_OpenSession", fCloseSession: "C_CloseSession", fGetSessionInfo: "C_GetSessionInfo",
	fLogin: "C_Login", fLogout: "C_Logout", fCreateObject: "C_CreateObject", fDestroyObject: "C_DestroyObject",
	fGetAttributeValue: "C_GetAttributeValue", fFindObjectsInit: "C_FindObjectsInit",
	fFindObjects: "C_FindObjects", fFindObjectsFinal: "C_FindObjectsFinal", fDecryptInit: "C_DecryptInit",
	fDecrypt: "C_Decrypt", fSignInit: "C_SignInit", fSign: "C_Sign", fGenerateKeyPair: "C_GenerateKeyPair",
	fDeriveKey: "C_DeriveKey",
}

// Error is a failed call: either the module's return value, or, when Lie is
// set, an answer that breaks the specification or a limit.
type Error struct {
	Function string
	RV       uint64
	Lie      string
	// TooLarge says that the Lie is a limit that was passed.
	TooLarge bool
}

func (e *Error) Error() string {
	if e.Lie != "" {
		return e.Function + ": " + e.Lie
	}
	return e.Function + " failed"
}

// Lib is a loaded module.
type Lib struct {
	// List is the address of the module's function list, which identifies the
	// module within the process.
	List uintptr
	fn   [functions]uintptr
	// ulong is the size of CK_ULONG, and packed is set where structures are
	// packed to one octet: on Windows (2.1).
	ulong  int
	packed bool
}

func platform() (ulong int, packed bool) {
	if runtime.GOOS == "windows" {
		return 4, true
	}
	return 8, false
}

// Load loads the module at path and reads its function list. A library once
// loaded stays loaded.
func Load(path string) (*Lib, error) {
	if !ffi.Available {
		return nil, ffi.ErrUnsupported
	}
	handle, err := ffi.Open(path)
	if err != nil {
		return nil, err
	}
	get, err := ffi.Sym(handle, "C_GetFunctionList")
	if err != nil {
		return nil, err
	}
	l := &Lib{}
	l.ulong, l.packed = platform()
	var pins mem.Pins
	defer pins.Free()
	out, outAddr := pins.Alloc(8)
	if rv := l.truncate(ffi.Call(get, outAddr)); rv != 0 {
		return nil, &Error{Function: "C_GetFunctionList", RV: rv}
	}
	l.List = uintptr(binary.LittleEndian.Uint64(out))
	bad := func(what string) error { return &Error{Function: "C_GetFunctionList", Lie: what} }
	if l.List == 0 {
		return nil, bad("no function list")
	}
	version := mem.Read(l.List, 2)
	if version[0] != 2 && version[0] != 3 {
		return nil, bad("unknown version of the function list")
	}
	// CK_VERSION is two octets; the pointers that follow are aligned unless
	// packed.
	first := 8
	if l.packed {
		first = 2
	}
	table := mem.Read(l.List+uintptr(first), 8*functions)
	for i := range l.fn {
		l.fn[i] = uintptr(binary.LittleEndian.Uint64(table[8*i:]))
	}
	return l, nil
}

// truncate takes a CK_ULONG out of a result register.
func (l *Lib) truncate(r uintptr) uint64 {
	if l.ulong == 4 {
		return uint64(uint32(r))
	}
	return uint64(r)
}

// Unavailable is CK_UNAVAILABLE_INFORMATION, all ones.
func (l *Lib) unavailable() uint64 { return ^uint64(0) >> (64 - 8*l.ulong) }

func (l *Lib) call(f int, args ...uintptr) error {
	if l.fn[f] == 0 {
		return &Error{Function: names[f], RV: CKRFunctionNotSupported}
	}
	if rv := l.truncate(ffi.Call(l.fn[f], args...)); rv != CKROK {
		return &Error{Function: names[f], RV: rv}
	}
	return nil
}

func (l *Lib) lie(f int, what string) error { return &Error{Function: names[f], Lie: what} }

func (l *Lib) limit(f int, what string) error {
	return &Error{Function: names[f], Lie: what, TooLarge: true}
}

// Initialize calls C_Initialize, asking the module to use the operating
// system's locks (5.4). It reports whether this call initialised the module:
// it is false when something else in the process had done so.
func (l *Lib) Initialize() (bool, error) {
	var pins mem.Pins
	defer pins.Free()
	// CK_C_INITIALIZE_ARGS: four functions, flags, pReserved.
	w := l.writer()
	for range 4 {
		w.pointer(0)
	}
	w.ulong(cKFOSLockingOK)
	w.pointer(0)
	err := l.call(fInitialize, w.pin(&pins))
	if e, ok := err.(*Error); ok && e.RV == CKRAlreadyInitialized {
		return false, nil
	}
	return err == nil, err
}

// Finalize calls C_Finalize.
func (l *Lib) Finalize() error { return l.call(fFinalize, 0) }

// Info is CK_INFO.
type Info struct {
	CryptokiMajor, CryptokiMinor byte
	Manufacturer, Description    string
	LibraryMajor, LibraryMinor   byte
}

// GetInfo calls C_GetInfo.
func (l *Lib) GetInfo() (Info, error) {
	var pins mem.Pins
	defer pins.Free()
	b, addr := pins.Alloc(128)
	if err := l.call(fGetInfo, addr); err != nil {
		return Info{}, err
	}
	r := l.reader(b)
	var i Info
	i.CryptokiMajor, i.CryptokiMinor = r.octet(), r.octet()
	i.Manufacturer = r.text(32)
	r.ulong() // flags
	i.Description = r.text(32)
	i.LibraryMajor, i.LibraryMinor = r.octet(), r.octet()
	return i, nil
}

// GetSlotList calls C_GetSlotList for all slots.
func (l *Lib) GetSlotList() ([]uint64, error) { return l.list(fGetSlotList, 0, maxSlots) }

// GetMechanismList calls C_GetMechanismList.
func (l *Lib) GetMechanismList(slot uint64) ([]uint64, error) {
	return l.list(fGetMechanismList, slot, maxMechanisms)
}

// list reads a list of CK_ULONG in the two calls of 5.2: first its length.
// first is the argument before the list and the count.
func (l *Lib) list(f int, slot uint64, limit int) ([]uint64, error) {
	var pins mem.Pins
	defer pins.Free()
	count, countAddr := pins.Alloc(l.ulong)
	first := uintptr(slot)
	if f == fGetSlotList {
		first = 0 // tokenPresent
	}
	for attempt := 0; ; attempt++ {
		clear(count)
		if err := l.call(f, first, 0, countAddr); err != nil {
			return nil, err
		}
		n := l.getUlong(count)
		if n > uint64(limit) {
			return nil, l.limit(f, "too many entries")
		}
		if n == 0 {
			return nil, nil
		}
		b, addr := pins.Alloc(int(n) * l.ulong)
		err := l.call(f, first, addr, countAddr)
		if e, ok := err.(*Error); ok && e.RV == CKRBufferTooSmall && attempt == 0 {
			continue // the list grew between the calls
		}
		if err != nil {
			return nil, err
		}
		m := l.getUlong(count)
		if m > n {
			return nil, l.lie(f, "more entries than there was room for")
		}
		out := make([]uint64, m)
		r := l.reader(b)
		for i := range out {
			out[i] = r.ulong()
		}
		return out, nil
	}
}

// SlotInfo is CK_SLOT_INFO.
type SlotInfo struct {
	Description, Manufacturer string
	Flags                     uint64
}

// GetSlotInfo calls C_GetSlotInfo.
func (l *Lib) GetSlotInfo(slot uint64) (SlotInfo, error) {
	var pins mem.Pins
	defer pins.Free()
	b, addr := pins.Alloc(128)
	if err := l.call(fGetSlotInfo, uintptr(slot), addr); err != nil {
		return SlotInfo{}, err
	}
	r := l.reader(b)
	return SlotInfo{Description: r.text(64), Manufacturer: r.text(32), Flags: r.ulong()}, nil
}

// TokenInfo is CK_TOKEN_INFO, without the fields nothing here reads.
type TokenInfo struct {
	Label, Manufacturer, Model, Serial string
	Flags                              uint64
	MaxPINLen, MinPINLen               uint64
}

// GetTokenInfo calls C_GetTokenInfo.
func (l *Lib) GetTokenInfo(slot uint64) (TokenInfo, error) {
	var pins mem.Pins
	defer pins.Free()
	b, addr := pins.Alloc(256)
	if err := l.call(fGetTokenInfo, uintptr(slot), addr); err != nil {
		return TokenInfo{}, err
	}
	r := l.reader(b)
	t := TokenInfo{Label: r.text(32), Manufacturer: r.text(32), Model: r.text(16), Serial: r.text(16), Flags: r.ulong()}
	for range 4 { // session counts
		r.ulong()
	}
	t.MaxPINLen, t.MinPINLen = r.ulong(), r.ulong()
	return t, nil
}

// OpenSession calls C_OpenSession for a serial session.
func (l *Lib) OpenSession(slot uint64, readWrite bool) (uint64, error) {
	flags := uintptr(cKFSerialSession)
	if readWrite {
		flags |= cKFRWSession
	}
	var pins mem.Pins
	defer pins.Free()
	h, addr := pins.Alloc(l.ulong)
	if err := l.call(fOpenSession, uintptr(slot), flags, 0, 0, addr); err != nil {
		return 0, err
	}
	if l.getUlong(h) == 0 {
		return 0, l.lie(fOpenSession, "no session handle")
	}
	return l.getUlong(h), nil
}

// CloseSession calls C_CloseSession.
func (l *Lib) CloseSession(session uint64) error { return l.call(fCloseSession, uintptr(session)) }

// GetSessionInfo calls C_GetSessionInfo and returns the state of the session.
func (l *Lib) GetSessionInfo(session uint64) (state uint64, err error) {
	var pins mem.Pins
	defer pins.Free()
	b, addr := pins.Alloc(64)
	if err := l.call(fGetSessionInfo, uintptr(session), addr); err != nil {
		return 0, err
	}
	r := l.reader(b)
	r.ulong() // slotID
	return r.ulong(), nil
}

// Login logs the normal user in. With a nil pin the token asks for it itself,
// over its protected authentication path.
func (l *Lib) Login(session uint64, pin []byte) error {
	var pins mem.Pins
	defer pins.Free() // wipes the copy of the PIN
	var addr uintptr
	if pin != nil {
		var b []byte
		b, addr = pins.Alloc(len(pin))
		copy(b, pin)
	}
	return l.call(fLogin, uintptr(session), cKUUser, addr, uintptr(len(pin)))
}

// Logout calls C_Logout.
func (l *Lib) Logout(session uint64) error { return l.call(fLogout, uintptr(session)) }

// Attribute is CK_ATTRIBUTE with its value.
type Attribute struct {
	Type  uint64
	Value []byte
}

// Ulong is the attribute of type t holding the CK_ULONG v.
func (l *Lib) Ulong(t, v uint64) Attribute {
	w := l.writer()
	w.ulong(v)
	return Attribute{t, w.b}
}

// Bool is the attribute of type t holding the CK_BBOOL v.
func Bool(t uint64, v bool) Attribute {
	if v {
		return Attribute{t, []byte{1}}
	}
	return Attribute{t, []byte{0}}
}

// ReadUlong reads an attribute value that is a CK_ULONG.
func (l *Lib) ReadUlong(v []byte) (uint64, bool) {
	if len(v) != l.ulong {
		return 0, false
	}
	return l.getUlong(v), true
}

// template writes an array of CK_ATTRIBUTE and pins it with its values.
func (l *Lib) template(pins *mem.Pins, attrs []Attribute) (addr, count uintptr) {
	w := l.writer()
	for _, a := range attrs {
		b, v := pins.Alloc(len(a.Value))
		copy(b, a.Value)
		w.ulong(a.Type)
		w.pointer(v)
		w.ulong(uint64(len(a.Value)))
		w.align()
	}
	return w.pin(pins), uintptr(len(attrs))
}

// FindObjects returns the handles of the objects that match the template, and
// fails if there are more than limit.
func (l *Lib) FindObjects(session uint64, attrs []Attribute, limit int) (found []uint64, err error) {
	var pins mem.Pins
	defer pins.Free()
	t, n := l.template(&pins, attrs)
	if err := l.call(fFindObjectsInit, uintptr(session), t, n); err != nil {
		return nil, err
	}
	defer func() {
		if e := l.call(fFindObjectsFinal, uintptr(session)); err == nil && e != nil {
			found, err = nil, e
		}
	}()
	b, addr := pins.Alloc(findBatch * l.ulong)
	count, countAddr := pins.Alloc(l.ulong)
	for {
		clear(count)
		if err := l.call(fFindObjects, uintptr(session), addr, findBatch, countAddr); err != nil {
			return nil, err
		}
		got := l.getUlong(count)
		if got == 0 {
			return found, nil
		}
		if got > findBatch {
			return nil, l.lie(fFindObjects, "more objects than were asked for")
		}
		r := l.reader(b)
		for range got {
			h := r.ulong()
			if h == 0 {
				return nil, l.lie(fFindObjects, "no object handle")
			}
			found = append(found, h)
		}
		if len(found) > limit {
			return nil, l.limit(fFindObjects, "too many objects")
		}
	}
}

// GetAttribute reads one attribute of an object. It returns ok false if the
// object has no such attribute or will not reveal it (5.7.5).
func (l *Lib) GetAttribute(session, object, t uint64) (value []byte, ok bool, err error) {
	var pins mem.Pins
	defer pins.Free()
	// One CK_ATTRIBUTE: type, pValue, ulValueLen.
	w := l.writer()
	w.ulong(t)
	w.pointer(0)
	lengthAt := w.ulong(0)
	w.align()
	attr, attrAddr := pins.Alloc(len(w.b))
	copy(attr, w.b)
	read := func() (uint64, bool, error) {
		err := l.call(fGetAttributeValue, uintptr(session), uintptr(object), attrAddr, 1)
		if e, is := err.(*Error); is && (e.RV == cKRAttributeSensitive || e.RV == cKRAttributeTypeInvalid) {
			return 0, false, nil
		}
		if err != nil {
			return 0, false, err
		}
		n := l.getUlong(attr[lengthAt:])
		return n, n != l.unavailable(), nil
	}
	n, ok, err := read()
	if !ok || err != nil {
		return nil, false, err
	}
	if n > maxAttribute {
		return nil, false, l.limit(fGetAttributeValue, "attribute too long")
	}
	b, addr := pins.Alloc(int(n))
	binary.LittleEndian.PutUint64(attr[w.pointerAt:], uint64(addr))
	m, ok, err := read()
	if !ok || err != nil {
		return nil, false, err
	}
	if m > n {
		return nil, false, l.lie(fGetAttributeValue, "a longer value than there was room for")
	}
	return append([]byte{}, b[:m]...), true, nil
}

// handle makes a call whose last argument receives an object handle.
func (l *Lib) handle(pins *mem.Pins, f int, args ...uintptr) (uint64, error) {
	h, addr := pins.Alloc(l.ulong)
	if err := l.call(f, append(args, addr)...); err != nil {
		return 0, err
	}
	if l.getUlong(h) == 0 {
		return 0, l.lie(f, "no object handle")
	}
	return l.getUlong(h), nil
}

// CreateObject calls C_CreateObject.
func (l *Lib) CreateObject(session uint64, attrs []Attribute) (uint64, error) {
	var pins mem.Pins
	defer pins.Free()
	t, n := l.template(&pins, attrs)
	return l.handle(&pins, fCreateObject, uintptr(session), t, n)
}

// DestroyObject calls C_DestroyObject.
func (l *Lib) DestroyObject(session, object uint64) error {
	return l.call(fDestroyObject, uintptr(session), uintptr(object))
}

// Mechanism is CK_MECHANISM.
type Mechanism struct {
	Type uint64
	// Param, if set, returns the parameter, pinning what it points to.
	Param func(l *Lib, pins *mem.Pins) []byte
}

func (l *Lib) mechanism(pins *mem.Pins, m Mechanism) uintptr {
	var param []byte
	if m.Param != nil {
		param = m.Param(l, pins)
	}
	var addr uintptr
	if param != nil {
		var b []byte
		b, addr = pins.Alloc(len(param))
		copy(b, param)
	}
	w := l.writer()
	w.ulong(m.Type)
	w.pointer(addr)
	w.ulong(uint64(len(param)))
	return w.pin(pins)
}

// GenerateKeyPair calls C_GenerateKeyPair.
func (l *Lib) GenerateKeyPair(session uint64, m Mechanism, public, private []Attribute) (pub, priv uint64, err error) {
	var pins mem.Pins
	defer pins.Free()
	mech := l.mechanism(&pins, m)
	pt, pn := l.template(&pins, public)
	st, sn := l.template(&pins, private)
	a, aAddr := pins.Alloc(l.ulong)
	b, bAddr := pins.Alloc(l.ulong)
	if err := l.call(fGenerateKeyPair, uintptr(session), mech, pt, pn, st, sn, aAddr, bAddr); err != nil {
		return 0, 0, err
	}
	pub, priv = l.getUlong(a), l.getUlong(b)
	if pub == 0 || priv == 0 {
		return 0, 0, l.lie(fGenerateKeyPair, "no object handle")
	}
	return pub, priv, nil
}

// DeriveKey calls C_DeriveKey.
func (l *Lib) DeriveKey(session uint64, m Mechanism, base uint64, attrs []Attribute) (uint64, error) {
	var pins mem.Pins
	defer pins.Free()
	mech := l.mechanism(&pins, m)
	t, n := l.template(&pins, attrs)
	return l.handle(&pins, fDeriveKey, uintptr(session), mech, uintptr(base), t, n)
}

// SignInit calls C_SignInit.
func (l *Lib) SignInit(session uint64, m Mechanism, key uint64) error {
	return l.start(fSignInit, session, m, key)
}

// DecryptInit calls C_DecryptInit.
func (l *Lib) DecryptInit(session uint64, m Mechanism, key uint64) error {
	return l.start(fDecryptInit, session, m, key)
}

func (l *Lib) start(f int, session uint64, m Mechanism, key uint64) error {
	var pins mem.Pins
	defer pins.Free()
	return l.call(f, uintptr(session), l.mechanism(&pins, m), uintptr(key))
}

// resultRoom is the room given for a signature or a plaintext, more than any
// mechanism used here produces. A module that finds too little room keeps the
// operation active (5.2), and the session then refuses everything else until it
// is closed, so the room never depends on what the key is believed to be.
const resultRoom = 1 << 16

// Sign calls C_Sign once, which ends the operation. The length of the result is
// for the caller to check.
func (l *Lib) Sign(session uint64, data []byte) ([]byte, error) {
	return l.finish(fSign, session, data)
}

// Decrypt calls C_Decrypt once, which ends the operation, and refuses a result
// of more than size octets.
func (l *Lib) Decrypt(session uint64, data []byte, size int) ([]byte, error) {
	out, err := l.finish(fDecrypt, session, data)
	if err == nil && len(out) > size {
		clear(out)
		return nil, l.lie(fDecrypt, "a longer result than the key gives")
	}
	return out, err
}

func (l *Lib) finish(f int, session uint64, data []byte) ([]byte, error) {
	var pins mem.Pins
	defer pins.Free()
	in, inAddr := pins.Alloc(len(data))
	copy(in, data)
	out, outAddr := pins.Alloc(resultRoom)
	count, countAddr := pins.Alloc(l.ulong)
	w := l.writer()
	w.ulong(resultRoom)
	copy(count, w.b)
	if err := l.call(f, uintptr(session), inAddr, uintptr(len(data)), outAddr, countAddr); err != nil {
		return nil, err
	}
	n := l.getUlong(count)
	if n > resultRoom {
		return nil, l.lie(f, "a longer result than there was room for")
	}
	return append([]byte{}, out[:n]...), nil
}

// PSSParams is CK_RSA_PKCS_PSS_PARAMS (6.1.6).
func PSSParams(hash, mgf, salt uint64) func(*Lib, *mem.Pins) []byte {
	return func(l *Lib, _ *mem.Pins) []byte {
		w := l.writer()
		w.ulong(hash)
		w.ulong(mgf)
		w.ulong(salt)
		return w.b
	}
}

// OAEPParams is CK_RSA_PKCS_OAEP_PARAMS with an empty label (6.1.7).
func OAEPParams(hash, mgf uint64) func(*Lib, *mem.Pins) []byte {
	return func(l *Lib, _ *mem.Pins) []byte {
		w := l.writer()
		w.ulong(hash)
		w.ulong(mgf)
		w.ulong(cKZDataSpecified)
		w.pointer(0)
		w.ulong(0)
		w.align()
		return w.b
	}
}

// ECDH1Params is CK_ECDH1_DERIVE_PARAMS with no key derivation (6.3.17).
func ECDH1Params(public []byte) func(*Lib, *mem.Pins) []byte {
	return func(l *Lib, pins *mem.Pins) []byte {
		b, addr := pins.Alloc(len(public))
		copy(b, public)
		w := l.writer()
		w.ulong(cKDNull)
		w.ulong(0) // ulSharedDataLen
		w.pointer(0)
		w.ulong(uint64(len(public)))
		w.pointer(addr)
		w.align()
		return w.b
	}
}

// EdDSAParams is CK_EDDSA_PARAMS for pure EdDSA with a context (6.3.14).
func EdDSAParams(context []byte) func(*Lib, *mem.Pins) []byte {
	return func(l *Lib, pins *mem.Pins) []byte {
		b, addr := pins.Alloc(len(context))
		copy(b, context)
		w := l.writer()
		w.octet(0) // phFlag
		w.ulong(uint64(len(context)))
		w.pointer(addr)
		w.align()
		return w.b
	}
}

// writer lays out a structure as the module's compiler does.
type writer struct {
	l         *Lib
	b         []byte
	pointerAt int // offset of the last pointer written
}

func (l *Lib) writer() *writer { return &writer{l: l} }

func (l *Lib) pad(n, size int) int {
	if l.packed {
		return n
	}
	return (n + size - 1) / size * size
}

func (w *writer) padTo(size int) {
	w.b = append(w.b, make([]byte, w.l.pad(len(w.b), size)-len(w.b))...)
}

func (w *writer) octet(v byte) { w.b = append(w.b, v) }

// ulong appends a CK_ULONG and returns its offset.
func (w *writer) ulong(v uint64) int {
	w.padTo(w.l.ulong)
	at := len(w.b)
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	w.b = append(w.b, b[:w.l.ulong]...)
	return at
}

// pointer appends a pointer; every platform here has 64-bit ones.
func (w *writer) pointer(v uintptr) {
	w.padTo(8)
	w.pointerAt = len(w.b)
	w.b = binary.LittleEndian.AppendUint64(w.b, uint64(v))
}

// align pads the structure to the alignment of its largest member.
func (w *writer) align() { w.padTo(8) }

func (w *writer) pin(pins *mem.Pins) uintptr {
	b, addr := pins.Alloc(len(w.b))
	copy(b, w.b)
	return addr
}

// reader reads a structure of fixed size from a buffer at least as large.
type reader struct {
	l  *Lib
	b  []byte
	at int
}

func (l *Lib) reader(b []byte) *reader { return &reader{l: l, b: b} }

func (l *Lib) getUlong(b []byte) uint64 {
	if l.ulong == 4 {
		return uint64(binary.LittleEndian.Uint32(b))
	}
	return binary.LittleEndian.Uint64(b)
}

func (r *reader) octet() byte {
	r.at++
	return r.b[r.at-1]
}

func (r *reader) ulong() uint64 {
	r.at = r.l.pad(r.at, r.l.ulong)
	v := r.l.getUlong(r.b[r.at:])
	r.at += r.l.ulong
	return v
}

// text reads a blank-padded UTF-8 field (3.1). Control characters and invalid
// encodings are replaced, so that a token's strings are safe to print.
func (r *reader) text(n int) string {
	s := strings.ToValidUTF8(string(r.b[r.at:r.at+n]), "\uFFFD")
	r.at += n
	s = strings.Map(func(c rune) rune {
		if c < 0x20 || c >= 0x7f && c < 0xa0 {
			return '\uFFFD'
		}
		return c
	}, strings.TrimRight(s, "\x00"))
	return strings.TrimRight(s, " ")
}

// Bytes is a parameter given as its octets.
func Bytes(p []byte) func(*Lib, *mem.Pins) []byte {
	return func(*Lib, *mem.Pins) []byte { return p }
}
