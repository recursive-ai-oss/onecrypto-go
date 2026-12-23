package hwkeys

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync"

	"recursiveai.org/go/internal/ffi"
	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/hwkeys/internal/pkcs11"
)

// shared is a module as the process knows it. PKCS #11 allows one
// C_Initialize per process (5.4), so every [Module] loaded from the same
// library shares one of these.
type shared struct {
	// mu serialises every call into the module and guards what follows.
	mu  sync.Mutex
	lib *pkcs11.Lib
	// users is the number of open Modules, and ours is set when C_Initialize
	// was called here, so that C_Finalize is ours to call.
	users int
	ours  bool
}

var (
	registryMu sync.Mutex
	registry   = map[uintptr]*shared{}
)

// Module is a loaded PKCS #11 module.
type Module struct {
	s *shared
	// closed and sessions are guarded by s.mu.
	closed   bool
	sessions []*Session
}

// LoadModule loads and starts the module at path, which must be absolute: the
// module itself is not searched for, because whatever is loaded runs inside the
// program. Loading a library that is already loaded shares it. The library itself
// stays in the process until the process ends.
//
// The libraries the module needs are looked for. On Linux and macOS the dynamic
// loader does that by its own rules. On Windows they are looked for, in this
// order, in the folder that holds the module, in the program's folder, in folders
// the program added with AddDllDirectory or SetDllDirectory, and in System32,
// but not in the current directory or PATH: a module that needs a DLL from
// anywhere else fails to load until its folder is added. A DLL the process has
// already loaded, and one of Windows' known DLLs, is used as it is. What the
// module loads by itself once it is running follows its own rules.
func LoadModule(path string) (*Module, error) {
	if !filepath.IsAbs(path) {
		return nil, fail(Argument, "the path of a module must be absolute")
	}
	s, err := shareOf(path)
	if err != nil {
		return nil, err
	}
	// The registry is not locked here, so that a module that is busy holds up
	// no other.
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.users == 0 {
		ours, err := s.lib.Initialize()
		if err != nil {
			e := wrap(err).(*Error)
			e.Reason = Unavailable
			return nil, e
		}
		s.ours = ours
	}
	s.users++
	return &Module{s: s}, nil
}

// shareOf loads the library at path and returns what the process knows it by.
func shareOf(path string) (*shared, error) {
	registryMu.Lock()
	defer registryMu.Unlock()
	lib, err := pkcs11.Load(path)
	if errors.Is(err, ffi.ErrUnsupported) {
		return nil, &Error{Reason: Unavailable,
			Err: fmt.Errorf("PKCS #11 modules cannot be loaded on this platform: %w", onecrypto.ErrUnsupported)}
	}
	var p *pkcs11.Error
	if errors.As(err, &p) {
		e := wrap(err).(*Error)
		e.Reason = Unavailable
		return nil, e
	}
	if err != nil {
		return nil, &Error{Reason: Unavailable, Err: err}
	}
	s := registry[lib.List]
	if s == nil {
		s = &shared{lib: lib}
		registry[lib.List] = s
	}
	return s, nil
}

// use runs f with the module locked, unless m is closed.
func (m *Module) use(f func(*pkcs11.Lib) error) error {
	m.s.mu.Lock()
	defer m.s.mu.Unlock()
	if m.closed {
		return fail(Closed, "the module is closed")
	}
	return wrap(f(m.s.lib))
}

// Close closes every session opened through m and, when no other Module shares
// the library, calls C_Finalize. It waits for a call into the module that is
// still running. Closing twice does nothing.
func (m *Module) Close() error {
	m.s.mu.Lock()
	defer m.s.mu.Unlock()
	if m.closed {
		return nil
	}
	var first error
	for _, s := range slices.Clone(m.sessions) {
		if err := s.close(); err != nil && first == nil {
			first = err
		}
	}
	m.closed = true
	m.s.users--
	if m.s.users == 0 && m.s.ours {
		if err := m.s.lib.Finalize(); err != nil && first == nil {
			first = wrap(err)
		}
	}
	return first
}

// Version is a version of two numbers.
type Version struct{ Major, Minor int }

// ModuleInfo describes a module. Its strings are the module's own.
type ModuleInfo struct {
	Manufacturer, Description string
	// Cryptoki is the version of PKCS #11 the module implements.
	Cryptoki, Library Version
}

// Info returns what the module says about itself.
func (m *Module) Info() (ModuleInfo, error) {
	var out ModuleInfo
	err := m.use(func(l *pkcs11.Lib) error {
		i, err := l.GetInfo()
		out = ModuleInfo{Manufacturer: i.Manufacturer, Description: i.Description,
			Cryptoki: Version{int(i.CryptokiMajor), int(i.CryptokiMinor)},
			Library:  Version{int(i.LibraryMajor), int(i.LibraryMinor)}}
		return err
	})
	return out, err
}

// Slot is a slot of a module, which may hold a token. Its number can change
// between runs: find a token by its label.
type Slot struct {
	ID                        uint64
	Description, Manufacturer string
	TokenPresent              bool

	module *Module
}

// Slots lists the slots of the module.
func (m *Module) Slots() ([]Slot, error) {
	var out []Slot
	err := m.use(func(l *pkcs11.Lib) error {
		ids, err := l.GetSlotList()
		if err != nil {
			return err
		}
		for _, id := range ids {
			info, err := l.GetSlotInfo(id)
			if err != nil {
				return err
			}
			out = append(out, Slot{ID: id, Description: info.Description, Manufacturer: info.Manufacturer,
				TokenPresent: info.Flags&pkcs11.CKFTokenPresent != 0, module: m})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// FindSlot returns the slot that holds the initialised token with the label,
// or for "" the only initialised token there is. It fails if no token or more
// than one matches. A label is not proof of which token this is: anyone can
// give a token any label.
func (m *Module) FindSlot(label string) (Slot, error) {
	slots, err := m.Slots()
	if err != nil {
		return Slot{}, err
	}
	var found []Slot
	for _, s := range slots {
		if !s.TokenPresent {
			continue
		}
		info, err := s.TokenInfo()
		if err != nil {
			continue // a token that cannot be read has no label to match
		}
		if info.Initialized && (label == "" || info.Label == label) {
			found = append(found, s)
		}
	}
	switch len(found) {
	case 0:
		return Slot{}, fail(TokenAbsent, "none matches")
	case 1:
		return found[0], nil
	}
	return Slot{}, fail(AmbiguousToken, "name one by a label that only it has, or take it from Slots")
}

// TokenInfo describes a token.
type TokenInfo struct {
	Label, Manufacturer, Model, SerialNumber string
	Initialized, LoginRequired               bool
	UserPINInitialized, UserPINLocked        bool
	WriteProtected                           bool
	// ProtectedAuthenticationPath is set for a token that takes its PIN by
	// itself, on a keypad for example: see [Session.LoginProtected].
	ProtectedAuthenticationPath bool
	MinPINLength, MaxPINLength  int
}

// TokenInfo describes the token in the slot.
func (s Slot) TokenInfo() (TokenInfo, error) {
	var out TokenInfo
	err := s.use(func(l *pkcs11.Lib) error {
		t, err := l.GetTokenInfo(s.ID)
		if err != nil {
			return err
		}
		has := func(f uint64) bool { return t.Flags&f != 0 }
		length := func(n uint64) int { return int(min(n, 1<<20)) }
		out = TokenInfo{Label: t.Label, Manufacturer: t.Manufacturer, Model: t.Model, SerialNumber: t.Serial,
			Initialized: has(pkcs11.CKFTokenInitialized), LoginRequired: has(pkcs11.CKFLoginRequired),
			UserPINInitialized: has(pkcs11.CKFUserPINInitialized), UserPINLocked: has(pkcs11.CKFUserPINLocked),
			WriteProtected:              has(pkcs11.CKFWriteProtected),
			ProtectedAuthenticationPath: has(pkcs11.CKFProtectedAuthenticationPath),
			MinPINLength:                length(t.MinPINLen), MaxPINLength: length(t.MaxPINLen)}
		return nil
	})
	return out, err
}

// Mechanism is the number of a PKCS #11 mechanism (CKM_*).
type Mechanism uint64

// Mechanisms lists what the token in the slot offers.
func (s Slot) Mechanisms() ([]Mechanism, error) {
	var out []Mechanism
	err := s.use(func(l *pkcs11.Lib) error {
		list, err := l.GetMechanismList(s.ID)
		for _, m := range list {
			out = append(out, Mechanism(m))
		}
		return err
	})
	return out, err
}

func (s Slot) use(f func(*pkcs11.Lib) error) error {
	if s.module == nil {
		return fail(Argument, "not a slot of a module")
	}
	return s.module.use(f)
}
