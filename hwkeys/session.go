package hwkeys

import (
	"bytes"
	"slices"

	"recursiveai.org/go/onecrypto/hwkeys/internal/pkcs11"
)

// SessionOptions configures a session. The zero value opens a read-only one.
type SessionOptions struct {
	// ReadWrite allows creating and destroying objects on the token.
	ReadWrite bool
	// AllowUncheckedSignatures releases a signature that cannot be checked
	// against the public key: one of [Session.SignRaw] with a mechanism that
	// is not understood here, or of a key too small for Go to verify with.
	// It weakens the protection against a faulty token, whose wrong RSA
	// signature can give the private key away. Signatures that can be checked
	// always are.
	AllowUncheckedSignatures bool
	// StandInSecret, of at least 16 random octets, keys the value that
	// [RSAKey.Decrypt] returns for a PKCS #1 v1.5 ciphertext it cannot open.
	// Without it the value comes from a raw RSA decryption with the private
	// key. For a key the token offers no raw RSA for this must be set, or a
	// decryption that names a session key length is refused. Keep it secret,
	// and give the same one everywhere a message could be sent again: in every
	// process, and after a restart. It is the one to set for keys of a session:
	// cms.RecipientKey.StandInSecret does not reach them.
	StandInSecret []byte `json:"-"`
}

// String hides the secret.
func (o SessionOptions) String() string { return "hwkeys.SessionOptions" }

// GoString hides the secret.
func (o SessionOptions) GoString() string { return o.String() }

func checkStandInSecret(s []byte) error {
	if n := len(s); n != 0 && n < 16 {
		return fail(Argument, "StandInSecret is shorter than 16 octets")
	}
	return nil
}

// Session is a session with a token. It is safe for concurrent use. After
// [Session.Close] it and its keys return errors that match fs.ErrClosed.
type Session struct {
	module *Module
	slot   Slot
	opts   SessionOptions

	// Guarded by the module's lock.
	handle     uint64
	closed     bool
	mechanisms []uint64
}

// OpenSession opens a session with the token in the slot. opts may be nil.
func (s Slot) OpenSession(opts *SessionOptions) (*Session, error) {
	session := &Session{module: s.module, slot: s}
	if opts != nil {
		session.opts = *opts
		session.opts.StandInSecret = bytes.Clone(opts.StandInSecret)
	}
	if err := checkStandInSecret(session.opts.StandInSecret); err != nil {
		return nil, err
	}
	err := s.use(func(l *pkcs11.Lib) error {
		list, err := l.GetMechanismList(s.ID)
		if err != nil {
			return err
		}
		session.mechanisms = list
		if session.handle, err = l.OpenSession(s.ID, session.opts.ReadWrite); err != nil {
			return err
		}
		s.module.sessions = append(s.module.sessions, session)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return session, nil
}

// Slot returns the slot the session was opened on.
func (s *Session) Slot() Slot { return s.slot }

// ReadWrite reports whether the session may change the token's objects.
func (s *Session) ReadWrite() bool { return s.opts.ReadWrite }

// use runs f with the module locked and the session open.
func (s *Session) use(f func(l *pkcs11.Lib) error) error {
	s.module.s.mu.Lock()
	defer s.module.s.mu.Unlock()
	if s.closed {
		return fail(Closed, "the session is closed")
	}
	return wrap(f(s.module.s.lib))
}

// offers is called with the module locked.
func (s *Session) offers(mechanism uint64) bool { return slices.Contains(s.mechanisms, mechanism) }

// Close closes the session. The token logs out when the last session of the
// program with it is closed. Closing twice does nothing.
func (s *Session) Close() error {
	s.module.s.mu.Lock()
	defer s.module.s.mu.Unlock()
	return s.close()
}

// close is called with the module locked.
func (s *Session) close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	clear(s.opts.StandInSecret)
	s.module.sessions = slices.DeleteFunc(s.module.sessions, func(o *Session) bool { return o == s })
	return wrap(s.module.s.lib.CloseSession(s.handle))
}

// The longest PIN passed on.
const maxPIN = 4096

// Login logs the user in with a PIN, in UTF-8. A token that is logged in
// already, through this or another session, gives an error of reason
// [AlreadyLoggedIn]. The copies made here are wiped; wiping pin itself is the
// caller's part. A refused PIN is never tried again,
// and each attempt may count towards the token locking it.
func (s *Session) Login(pin []byte) error {
	if len(pin) == 0 || len(pin) > maxPIN {
		return fail(BadPIN, "a PIN is empty or too long")
	}
	return s.use(func(l *pkcs11.Lib) error { return l.Login(s.handle, pin) })
}

// LoginProtected logs the user in on a token that takes the PIN by itself. It
// fails for any other token without trying.
func (s *Session) LoginProtected() error {
	return s.use(func(l *pkcs11.Lib) error {
		info, err := l.GetTokenInfo(s.slot.ID)
		if err != nil {
			return err
		}
		if info.Flags&pkcs11.CKFProtectedAuthenticationPath == 0 {
			return fail(BadPIN, "the token has no way of its own to take a PIN")
		}
		return l.Login(s.handle, nil)
	})
}

// Logout logs the user out, in every session with the token. It ends the keys
// opened while logged in, in all of them: an operation with one then fails with
// an error that matches fs.ErrClosed, also after another login. Open the keys
// again.
func (s *Session) Logout() error {
	return s.use(func(l *pkcs11.Lib) error { return l.Logout(s.handle) })
}

// LoggedIn asks the token whether the user is logged in.
func (s *Session) LoggedIn() (bool, error) {
	var in bool
	err := s.use(func(l *pkcs11.Lib) error {
		state, err := l.GetSessionInfo(s.handle)
		// CKS_RO_USER_FUNCTIONS and CKS_RW_USER_FUNCTIONS.
		in = state == 1 || state == 3
		return err
	})
	return in, err
}

// String names the session without anything of its options.
func (s *Session) String() string { return "hwkeys session" }

// GoString is String.
func (s *Session) GoString() string { return s.String() }
